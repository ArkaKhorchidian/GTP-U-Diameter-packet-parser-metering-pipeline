// SPDX-License-Identifier: MIT
//
// Reporter-side TEID-enumeration detector (CCS '25, technique T1).
//
// The T1 signature is a single source probing many distinct TEIDs — often
// sequentially, since most cores allocate TEIDs incrementally from 1 and use
// only the low 16 bits. This correlates unknown-TEID and nested-GTP-U alerts
// per source over a sliding window and raises one "enumeration suspected" alert
// when a source crosses a distinct-TEID threshold, so a scan is reported once
// rather than a million times.
//
// It runs entirely on the reporter thread, off the packet path, over a
// fixed-size open-addressing table so it never allocates while draining.
#pragma once

#include <array>
#include <cstdint>

#include "gtpm/flat_hash.hpp"
#include "gtpm/security.hpp"

namespace gtpm {

struct EnumVerdict {
  bool fire = false;        ///< threshold crossed on this event
  uint32_t distinct = 0;    ///< distinct TEIDs seen from this source in the window
  bool sequential = false;  ///< the probed TEIDs are largely consecutive
};

class EnumDetector {
 public:
  explicit EnumDetector(const SecurityConfig& cfg, size_t capacity = 4096)
      : cfg_(cfg), sources_(round_pow2(capacity)) {}

  /// Feed one security alert. Returns a verdict; `fire` is true at most once per
  /// source per window.
  EnumVerdict observe(const SecurityEvent& se) {
    // Only the probing signatures feed enumeration; a boundary-bridge alert is
    // a different attack and should not inflate this count.
    const bool probe = (se.flags & kSecUnknownTeid) || (se.flags & kSecNestedGtpu);
    if (!probe) return {};
    // The probed identifier is the inner TEID when nested, else the outer one.
    const uint32_t teid = se.inner_teid != 0 ? se.inner_teid : se.outer_teid;

    Source* s = sources_.find(se.outer_src_ip);
    if (s == nullptr) {
      Source fresh;
      fresh.window_start_ns = se.ts_ns;
      fresh.last_teid = teid;
      fresh.distinct = 1;
      fresh.sequential_run = 1;
      (void)sources_.insert(se.outer_src_ip, fresh);
      return {};
    }

    if (se.ts_ns - s->window_start_ns > cfg_.enum_window_ns) {
      // Window elapsed: restart the count for this source.
      s->window_start_ns = se.ts_ns;
      s->distinct = 1;
      s->sequential_run = 1;
      s->last_teid = teid;
      s->fired = false;
      return {};
    }

    if (teid != s->last_teid) {
      ++s->distinct;
      if (teid == s->last_teid + 1) {
        ++s->sequential_run;
      } else {
        s->sequential_run = 1;
      }
      s->last_teid = teid;
    }

    EnumVerdict v;
    v.distinct = s->distinct;
    v.sequential = s->sequential_run * 2 >= s->distinct;  // majority consecutive
    if (!s->fired && s->distinct >= cfg_.enum_distinct_teids) {
      s->fired = true;  // one alert per source per window
      v.fire = true;
    }
    return v;
  }

  void reset() { sources_.clear(); }

 private:
  struct Source {
    uint64_t window_start_ns = 0;
    uint32_t last_teid = 0;
    uint32_t distinct = 0;
    uint32_t sequential_run = 0;
    bool fired = false;
  };

  static size_t round_pow2(size_t v) {
    return v < 8 ? 8 : (std::has_single_bit(v) ? v : std::bit_ceil(v));
  }

  SecurityConfig cfg_;
  FlatHashU32<Source> sources_;
};

}  // namespace gtpm
