// SPDX-License-Identifier: MIT
//
// Ingest-side packet processing: raw frame in, MeterEvent (and optionally a Gy
// control event) out.
//
// This is the code that runs on the parser core. It performs no allocation, no
// I/O and no locking; the only thing it does with the world is push onto the
// rings. Keeping it a pure function of the frame is what makes it testable
// packet-by-packet and reusable from pcap replay, raw sockets and benchmarks.
#pragma once

#include <cstdint>

#include "gtpm/diameter.hpp"
#include "gtpm/gtpu.hpp"
#include "gtpm/meter_event.hpp"
#include "gtpm/net.hpp"
#include "gtpm/security.hpp"
#include "gtpm/seqlock.hpp"
#include "gtpm/spsc_ring.hpp"

namespace gtpm {

/// Per-thread ingest counters. Not shared, so plain integers.
struct IngestStats {
  uint64_t frames = 0;
  uint64_t frames_bytes = 0;
  uint64_t non_ip = 0;
  uint64_t not_gtpu_port = 0;
  uint64_t gtpu_parse_errors = 0;
  uint64_t gtpu_gpdus = 0;
  uint64_t gtpu_control = 0;
  uint64_t inner_parse_errors = 0;
  uint64_t diameter_messages = 0;
  uint64_t diameter_parse_errors = 0;
  uint64_t gy_events = 0;
  uint64_t events_pushed = 0;
  uint64_t events_dropped = 0;  ///< metering ring full: the number that matters
  uint64_t gy_events_dropped = 0;
  uint64_t truncated_frames = 0;
  // Security detection (CCS '25). Each is a count of packets that tripped the
  // corresponding bit; always bumped even when the alert ring is full.
  uint64_t sec_nested_gtpu = 0;
  uint64_t sec_encap_depth_exceeded = 0;
  uint64_t sec_inner_cp_proto = 0;
  uint64_t sec_inner_cp_dest = 0;
  uint64_t sec_boundary_bridge = 0;  ///< inner CP protocol AND inner CP destination
  uint64_t sec_inspection_incomplete = 0;
  uint64_t sec_alerts = 0;          ///< SecurityEvents that were emitted
  uint64_t sec_alerts_dropped = 0;  ///< alerts lost because the ring was full
};

/// The ingest thread publishes its stats into a seqlock this often (in frames)
/// so the metering thread can read a consistent copy for the snapshot without a
/// data race. A power of two so the check is a mask. 240 bytes every 64 frames
/// is a hot-in-L1 store amortising to well under a byte per frame.
inline constexpr uint32_t kIngestPublishEvery = 64;

enum class FrameOutcome : uint8_t {
  kMetered = 0,    ///< produced a MeterEvent
  kGyControl,      ///< produced one or more Gy control events
  kGtpuControl,    ///< Echo / Error Indication / End Marker
  kNotOurTraffic,  ///< not GTP-U and not Diameter
  kParseError,
  kDropped,  ///< ring full
};

struct IngestConfig {
  uint16_t gtpu_port = kGtpuPort;
  uint16_t diameter_port = kDiameterPort;
  bool parse_diameter = true;
  bool count_wire_bytes = true;
  /// Meter the inner IP total length rather than the captured bytes. This is
  /// what a charging function counts, and it stays correct under snaplen
  /// truncation.
  bool meter_inner_ip_length = true;
  /// Tunnel-abuse detection (CCS '25). Off by default: enabling it adds one
  /// predictable branch to the GTP-U path and, on a flagged packet only, a
  /// bounded re-inspection. See gtpm/security.hpp.
  SecurityConfig security{};
};

/// Stateless frame processor. Owns nothing; rings are supplied by the caller.
class Ingest {
 public:
  Ingest(SpscRing<MeterEvent>* meter_ring, SpscRing<GyEvent>* gy_ring, IngestConfig cfg = {})
      : cfg_(cfg), meter_ring_(meter_ring), gy_ring_(gy_ring) {}

  /// Route security alerts to `sink` (owned by the caller; may be null).
  void set_security_sink(SpscRing<SecurityEvent>* sink) noexcept { sec_ring_ = sink; }

  /// Publish IngestStats into `pub` periodically so another thread can read a
  /// consistent copy. Owned by the caller; may be null. Also call publish_stats()
  /// once after the last frame for an exact final value.
  void set_stats_sink(Seqlock<IngestStats>* pub) noexcept { stats_pub_ = pub; }

  /// Publish the current stats immediately. Must be called on the same thread
  /// that calls process_*(), i.e. the single writer of stats_.
  void publish_stats() noexcept {
    if (stats_pub_ != nullptr) stats_pub_->store(stats_);
  }

  [[nodiscard]] const IngestStats& stats() const noexcept { return stats_; }
  void reset_stats() noexcept { stats_ = IngestStats{}; }

  /// Process one Ethernet frame captured at `ts_ns`.
  FrameOutcome process_frame(Bytes frame, uint64_t ts_ns) noexcept {
    ++stats_.frames;
    stats_.frames_bytes += frame.size();

    const EthFrame eth = parse_ethernet(frame);
    if (!eth.valid) {
      ++stats_.non_ip;
      return FrameOutcome::kNotOurTraffic;
    }
    return process_ip(eth.payload, ts_ns, static_cast<uint16_t>(frame.size()));
  }

  /// Process one IP packet (no Ethernet header), e.g. from a raw IP socket.
  FrameOutcome process_ip(Bytes ip_packet, uint64_t ts_ns, uint16_t wire_bytes) noexcept {
    // Publish a consistent stats snapshot on a cadence so the metering thread's
    // reader never races the live struct. One predictable branch per packet.
    if (stats_pub_ != nullptr && (++publish_tick_ & (kIngestPublishEvery - 1)) == 0) {
      stats_pub_->store(stats_);
    }
    const IpPacket outer = parse_ip(ip_packet);
    if (!outer.valid) {
      ++stats_.non_ip;
      return FrameOutcome::kNotOurTraffic;
    }

    if (outer.tuple.proto == static_cast<uint8_t>(IpProto::kUdp) &&
        (outer.tuple.dst_port == cfg_.gtpu_port || outer.tuple.src_port == cfg_.gtpu_port)) {
      return process_gtpu(outer.l4_payload, ts_ns, wire_bytes, outer.tuple.src_v4(),
                          outer.tuple.dst_v4());
    }

    if (cfg_.parse_diameter && (outer.tuple.dst_port == cfg_.diameter_port ||
                                outer.tuple.src_port == cfg_.diameter_port)) {
      if (outer.tuple.proto == static_cast<uint8_t>(IpProto::kTcp)) {
        return process_diameter(outer.l4_payload, ts_ns);
      }
      if (outer.tuple.proto == static_cast<uint8_t>(IpProto::kSctp)) {
        return process_sctp_diameter(outer.l4_payload, ts_ns);
      }
    }

    ++stats_.not_gtpu_port;
    return FrameOutcome::kNotOurTraffic;
  }

  /// Process the UDP payload of a GTP-U packet. `outer_src`/`outer_dst` are the
  /// outer IPv4 addresses (0 for IPv6 or when not available); they attribute
  /// security alerts to a peer and are not used by metering.
  FrameOutcome process_gtpu(Bytes gtpu_pdu, uint64_t ts_ns, uint16_t wire_bytes,
                            uint32_t outer_src = 0, uint32_t outer_dst = 0) noexcept {
    GtpuHeader h;
    const GtpuStatus st = parse_gtpu(gtpu_pdu, h);
    if (st != GtpuStatus::kOk) {
      ++stats_.gtpu_parse_errors;
      if (st == GtpuStatus::kTruncated) ++stats_.truncated_frames;
      return FrameOutcome::kParseError;
    }

    MeterEvent ev;
    ev.ts_ns = ts_ns;
    ev.teid = h.teid;
    ev.msg_type = h.msg_type;
    ev.outer_src_ip = outer_src;
    ev.wire_bytes = cfg_.count_wire_bytes ? wire_bytes : 0;
    if (h.has_qfi) {
      ev.qfi = h.qfi;
      ev.flags |= kFlagHasQfi;
      // TS 38.415 PDU type 1 is uplink information, 0 is downlink.
      ev.dir = static_cast<uint8_t>(h.pdu_type == 1 ? Direction::kUplink : Direction::kDownlink);
    }

    if (!h.is_gpdu()) {
      ++stats_.gtpu_control;
      ev.flags |= kFlagControlPdu;
      ev.bytes = 0;
      return push_event(ev) ? FrameOutcome::kGtpuControl : FrameOutcome::kDropped;
    }

    ++stats_.gtpu_gpdus;
    const IpPacket inner = parse_ip(h.payload);
    if (inner.valid) {
      ev.flags |= kFlagInnerParsed;
      ev.bytes =
          cfg_.meter_inner_ip_length ? inner.ip_total_len : static_cast<uint32_t>(h.payload.size());
      ev.ip_version = inner.tuple.ip_version;
      ev.proto = inner.tuple.proto;
      ev.src_port = inner.tuple.src_port;
      ev.dst_port = inner.tuple.dst_port;
      ev.flow_key = flow_key(inner.tuple);
      if (inner.tuple.ip_version == 4) {
        ev.src_ip = inner.tuple.src_v4();
        ev.dst_ip = inner.tuple.dst_v4();
      }
      if (inner.tuple.fragmented) ev.flags |= kFlagFragmented;
    } else {
      // Not IP inside the tunnel (or truncated): still charge the bytes, since
      // the operator carried them, but do not invent a flow.
      ++stats_.inner_parse_errors;
      ev.bytes = static_cast<uint32_t>(h.payload.size());
    }

    // One predictable branch when detection is off; the rest of the cost is
    // paid only by packets that actually trip a bit.
    if (cfg_.security.enabled) [[unlikely]] {
      inspect_security(ev, h, inner, outer_dst);
    }

    return push_event(ev) ? FrameOutcome::kMetered : FrameOutcome::kDropped;
  }

  /// Tunnel-abuse detection over an already-parsed GTP-U + inner IP packet.
  /// Reads headers only; sets bits on `ev` and, when any bit is set, emits a
  /// SecurityEvent. Never touches metering state.
  void inspect_security(MeterEvent& ev, const GtpuHeader& outer_h, const IpPacket& inner,
                        uint32_t outer_dst) noexcept {
    const SecurityConfig& sc = cfg_.security;
    uint16_t bits = 0;

    // The innermost inner-IP packet is what the boundary-bridging / reflection
    // primitives actually target, so peel nested GTP-U (bounded) and classify
    // the innermost layer, not the outer one.
    IpPacket innermost = inner;
    uint8_t depth = 1;
    uint32_t inner_teid = 0;

    if (sc.detect_nested) {
      while (depth < kMaxInspectDepth && innermost.valid &&
             innermost.tuple.proto == static_cast<uint8_t>(IpProto::kUdp) &&
             (innermost.tuple.dst_port == cfg_.gtpu_port ||
              innermost.tuple.src_port == cfg_.gtpu_port)) {
        GtpuHeader nested;
        if (parse_gtpu(innermost.l4_payload, nested) != GtpuStatus::kOk || !nested.is_gpdu()) {
          break;
        }
        // A G-PDU whose payload is itself GTP-U has no legitimate cause on N3.
        bits |= kSecNestedGtpu;
        ++depth;
        inner_teid = nested.teid;
        innermost = parse_ip(nested.payload);
      }
      if (depth > sc.max_encap_depth) bits |= kSecEncapDepthExceeded;
    }

    if (sc.detect_inner_cp && innermost.valid) {
      bits |= classify_inner_cp_proto(innermost.tuple);
      if (!sc.cp_addrs.empty() && sc.cp_addrs.contains(innermost.tuple)) {
        bits |= kSecInnerCpDest;
      }
    }

    // A parser that gave up (IPv6 extension-header cap, mid-fragment) is the
    // silent blind spot both nested- and CP-detection can be steered into, so
    // make giving up loud rather than swallowing it.
    if (inspection_incomplete(innermost)) bits |= kSecInspectionIncomplete;

    ev.encap_depth = depth;
    ev.sec_flags = bits;
    if (bits != 0) emit_security(ev, outer_h, innermost, inner_teid, outer_dst, bits, depth);
  }

  /// Process the chunks of an SCTP packet on the Diameter port. Diameter
  /// messages are the user data of DATA / I-DATA chunks (RFC 9260 §3.3.1,
  /// RFC 8260 §2.1); the chunk header in front of them is not Diameter. Only
  /// unfragmented user messages (B and E both set) are parsed, mirroring the
  /// whole-messages-only rule for TCP segments.
  FrameOutcome process_sctp_diameter(Bytes chunks, uint64_t ts_ns) noexcept {
    constexpr uint8_t kSctpData = 0;
    constexpr uint8_t kSctpIData = 64;
    constexpr size_t kDataHeaderLen = 16;
    constexpr size_t kIDataHeaderLen = 20;
    constexpr uint8_t kBeginEnd = 0x03;

    bool produced = false;
    bool error = false;
    size_t off = 0;
    while (chunks.size() - off >= 4) {
      const uint8_t type = chunks[off];
      const uint8_t flags = chunks[off + 1];
      const size_t len = load_be16(chunks.data() + off + 2);
      if (len < 4 || len > chunks.size() - off) {
        ++stats_.diameter_parse_errors;
        error = true;
        break;
      }
      const size_t hdr = type == kSctpData    ? kDataHeaderLen
                         : type == kSctpIData ? kIDataHeaderLen
                                              : 0;
      if (hdr != 0) {
        if (len < hdr || (flags & kBeginEnd) != kBeginEnd) {
          ++stats_.diameter_parse_errors;  // fragmented or malformed user message
          error = true;
        } else {
          const FrameOutcome o = process_diameter(chunks.subspan(off + hdr, len - hdr), ts_ns);
          if (o == FrameOutcome::kGyControl) produced = true;
          if (o == FrameOutcome::kParseError) error = true;
        }
      }
      // Chunks are padded to a 4-byte boundary; the padding is not in `len`.
      const size_t advance = (len + 3) & ~size_t{3};
      if (advance >= chunks.size() - off) break;
      off += advance;
    }
    if (produced) return FrameOutcome::kGyControl;
    return error ? FrameOutcome::kParseError : FrameOutcome::kNotOurTraffic;
  }

  /// Process a buffer holding one or more complete Diameter messages.
  FrameOutcome process_diameter(Bytes payload, uint64_t ts_ns) noexcept {
    if (payload.empty()) return FrameOutcome::kNotOurTraffic;

    size_t offset = 0;
    bool produced = false;
    while (offset + kDiameterHeaderLen <= payload.size()) {
      DiameterHeader hdr;
      GyMessage gy;
      const Bytes rest = payload.subspan(offset);
      const DiameterStatus st = parse_diameter_gy(rest, hdr, gy);
      if (st != DiameterStatus::kOk) {
        ++stats_.diameter_parse_errors;
        return produced ? FrameOutcome::kGyControl : FrameOutcome::kParseError;
      }
      ++stats_.diameter_messages;
      offset += hdr.msg_length;

      if (hdr.is_credit_control()) {
        produced = emit_gy_events(gy, ts_ns) || produced;
      }
      if (hdr.msg_length == 0) break;  // defensive: parse_diameter rejects this
    }
    return produced ? FrameOutcome::kGyControl : FrameOutcome::kNotOurTraffic;
  }

 private:
  void emit_security(const MeterEvent& ev, const GtpuHeader& outer_h, const IpPacket& innermost,
                     uint32_t inner_teid, uint32_t outer_dst, uint16_t bits,
                     uint8_t depth) noexcept {
    if (bits & kSecNestedGtpu) ++stats_.sec_nested_gtpu;
    if (bits & kSecEncapDepthExceeded) ++stats_.sec_encap_depth_exceeded;
    if (bits & kSecInnerCpProtoAny) ++stats_.sec_inner_cp_proto;
    if (bits & kSecInnerCpDest) ++stats_.sec_inner_cp_dest;
    if (is_boundary_bridge(bits)) ++stats_.sec_boundary_bridge;
    if (bits & kSecInspectionIncomplete) ++stats_.sec_inspection_incomplete;

    if (sec_ring_ == nullptr) {
      ++stats_.sec_alerts;
      return;
    }
    SecurityEvent se;
    se.ts_ns = ev.ts_ns;
    se.outer_src_ip = ev.outer_src_ip;
    se.outer_dst_ip = outer_dst;
    se.outer_teid = outer_h.teid;
    se.inner_teid = inner_teid;
    se.flags = bits;
    se.encap_depth = depth;
    if (innermost.valid) {
      se.inner_proto = innermost.tuple.proto;
      se.inner_ip_version = innermost.tuple.ip_version;
      se.inner_src_port = innermost.tuple.src_port;
      se.inner_dst_port = innermost.tuple.dst_port;
      if (innermost.tuple.ip_version == 4) {
        se.inner_src_ip = innermost.tuple.src_v4();
        se.inner_dst_ip = innermost.tuple.dst_v4();
      }
    }
    if (sec_ring_->try_push(se)) {
      ++stats_.sec_alerts;
    } else {
      ++stats_.sec_alerts_dropped;
    }
  }

  bool push_event(const MeterEvent& ev) noexcept {
    if (meter_ring_ == nullptr) {
      ++stats_.events_pushed;
      return true;
    }
    if (meter_ring_->try_push(ev)) {
      ++stats_.events_pushed;
      return true;
    }
    // A full ring means the metering thread is behind. Drop and count: a data
    // plane that blocks here would push back onto the NIC and lose more.
    ++stats_.events_dropped;
    return false;
  }

  bool emit_gy_events(const GyMessage& gy, uint64_t ts_ns) noexcept {
    bool any = false;
    // One control event per MSCC block, so per-rating-group reports stay
    // separable downstream.
    const size_t blocks = gy.mscc_count == 0 ? 1 : gy.mscc_count;
    for (size_t i = 0; i < blocks; ++i) {
      GyEvent ev;
      ev.ts_ns = ts_ns;
      ev.imsi = gy.imsi;
      ev.has_imsi = gy.has_imsi;
      ev.is_request = gy.is_request;
      ev.cc_request_type = gy.cc_request_type;
      ev.cc_request_number = gy.cc_request_number;
      ev.result_code = gy.result_code;
      if (gy.mscc_count != 0) {
        const MsccInfo& m = gy.mscc[i];
        ev.rating_group = m.rating_group;
        ev.used_input_octets = m.used_input_octets;
        ev.used_output_octets = m.used_output_octets;
        ev.used_total_octets = m.used_total_octets;
        ev.granted_total_octets = m.granted_total_octets;
        ev.has_used = m.has_used;
        ev.has_granted = m.has_granted;
      }
      ++stats_.gy_events;
      if (gy_ring_ == nullptr || gy_ring_->try_push(ev)) {
        any = true;
      } else {
        ++stats_.gy_events_dropped;
      }
    }
    return any;
  }

  IngestConfig cfg_;
  SpscRing<MeterEvent>* meter_ring_ = nullptr;
  SpscRing<GyEvent>* gy_ring_ = nullptr;
  SpscRing<SecurityEvent>* sec_ring_ = nullptr;
  Seqlock<IngestStats>* stats_pub_ = nullptr;
  uint32_t publish_tick_ = 0;
  IngestStats stats_{};
};

}  // namespace gtpm
