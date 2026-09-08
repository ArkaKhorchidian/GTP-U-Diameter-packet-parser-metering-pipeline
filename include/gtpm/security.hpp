// SPDX-License-Identifier: MIT
//
// Detection layer for the tunnel-abuse attacks described in Shaik, Jaschek &
// Seifert, "Uncovering hidden paths in 5G core" (ACM CCS '25): GTP-U-in-GTP-U
// protocol tunneling, network boundary bridging to control-plane NFs, TEID/UE
// source-IP spoofing (the charging-fraud reflection primitive A2), and TEID
// enumeration.
//
// This pipeline is a passive tap: it never emits a packet, so it cannot and
// does not implement the TS 29.281 §7.3 error-indication response. What it does
// instead is classify the same conditions §7.3 describes and raise an alert,
// which is the correct role for a monitor and — for the source-binding check —
// also a metering-integrity guarantee: the pipeline should refuse to bill a
// subscriber for a packet whose inner source is not theirs.
//
// Every check here reads packet *headers* only and carries verdict bits, never
// payload bytes, which keeps it on the compliant side of the privacy/regulatory
// line the paper draws around user-plane content inspection (§8.1, §9).
#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "gtpm/net.hpp"

namespace gtpm {

// Well-known control-plane transport ports (3GPP TS 38.412 / TS 29.244 /
// TS 29.060). An inner payload addressed to one of these is a control protocol
// riding the user plane — the boundary-bridging signature.
inline constexpr uint16_t kNgapSctpPort = 38412;  // N2, NGAP over SCTP
inline constexpr uint16_t kPfcpUdpPort = 8805;    // N4, PFCP over UDP
inline constexpr uint16_t kGtpcUdpPort = 2123;    // GTP-C (GTPv2-C / GTPv1-C)

// Hard structural bound on how deep the parser will ever peel, independent of
// the configured alert threshold. A crafted nest cannot spin the loop past this.
inline constexpr int kMaxInspectDepth = 8;
// Fixed capacity for the control-plane address set; raising it is a deliberate
// act, not a config knob, so the per-packet scan stays bounded and branch-free.
inline constexpr size_t kMaxCpPrefixes = 16;

/// Per-packet security verdict bits. Set on the ingest thread (structural
/// checks) or the metering thread (the source-binding check, which needs the
/// TEID→UE-IP mapping). Carried in MeterEvent::sec_flags and echoed onto the
/// SecurityEvent.
enum SecFlag : uint16_t {
  kSecNestedGtpu = 1u << 0,            ///< inner payload is itself a GTP-U packet
  kSecEncapDepthExceeded = 1u << 1,    ///< nesting deeper than the configured bound
  kSecInnerCpProtoNgap = 1u << 2,      ///< inner (innermost) payload is NGAP/SCTP
  kSecInnerCpProtoPfcp = 1u << 3,      ///< inner payload is PFCP/UDP
  kSecInnerCpProtoGtpc = 1u << 4,      ///< inner payload is GTP-C/UDP
  kSecInnerCpDest = 1u << 5,           ///< inner destination is a control-plane NF
  kSecInspectionIncomplete = 1u << 6,  ///< the parser gave up (ext-header cap, fragment)
  kSecSourceSpoof = 1u << 7,           ///< inner source IP != the TEID's bound UE IP
  kSecUnknownTeid = 1u << 8,           ///< packet on a TEID with no installed session
};

/// Mask of the inner-control-protocol bits, for "is this any CP protocol".
inline constexpr uint16_t kSecInnerCpProtoAny =
    kSecInnerCpProtoNgap | kSecInnerCpProtoPfcp | kSecInnerCpProtoGtpc;

/// The high-confidence boundary-bridging signal: an inner control protocol
/// aimed at an inner control-plane destination. Either bit alone is noisy;
/// together the false-positive rate is low.
[[nodiscard]] constexpr bool is_boundary_bridge(uint16_t f) noexcept {
  return (f & kSecInnerCpProtoAny) && (f & kSecInnerCpDest);
}

[[nodiscard]] constexpr const char* sec_flag_name(SecFlag f) noexcept {
  switch (f) {
    case kSecNestedGtpu: return "nested-gtpu";
    case kSecEncapDepthExceeded: return "encap-depth-exceeded";
    case kSecInnerCpProtoNgap: return "inner-ngap";
    case kSecInnerCpProtoPfcp: return "inner-pfcp";
    case kSecInnerCpProtoGtpc: return "inner-gtpc";
    case kSecInnerCpDest: return "inner-cp-destination";
    case kSecInspectionIncomplete: return "inspection-incomplete";
    case kSecSourceSpoof: return "source-spoof";
    case kSecUnknownTeid: return "unknown-teid";
  }
  return "unknown";
}

// ---------------------------------------------------------------------------
// Control-plane address set — the ranges an inner destination is checked against
// ---------------------------------------------------------------------------

struct PrefixV4 {
  uint32_t network = 0;  ///< already masked
  uint32_t mask = 0;
  [[nodiscard]] bool contains(uint32_t addr) const noexcept { return (addr & mask) == network; }
};

struct PrefixV6 {
  IpAddr network{};  ///< already masked
  uint8_t bits = 0;
  [[nodiscard]] bool contains(const IpAddr& addr) const noexcept {
    int remaining = bits;
    for (size_t i = 0; i < addr.size() && remaining > 0; ++i) {
      const int take = remaining >= 8 ? 8 : remaining;
      const uint8_t m = static_cast<uint8_t>(0xFF << (8 - take));
      if ((addr[i] & m) != (network[i] & m)) return false;
      remaining -= 8;
    }
    return true;
  }
};

/// Fixed-size set of control-plane prefixes. One cache line of v4 ranges keeps
/// the common (IPv4) check L1-resident; the v6 side is a short list walked only
/// for inner IPv6.
struct CpAddressSet {
  std::array<PrefixV4, kMaxCpPrefixes> v4{};
  std::array<PrefixV6, kMaxCpPrefixes> v6{};
  uint32_t v4_count = 0;
  uint32_t v6_count = 0;

  [[nodiscard]] bool empty() const noexcept { return v4_count == 0 && v6_count == 0; }

  /// Branchless-ish linear scan; kMaxCpPrefixes is small and the array is
  /// contiguous, so the whole thing is a handful of predictable iterations.
  [[nodiscard]] bool contains(const FiveTuple& dst) const noexcept {
    if (dst.ip_version == 4) {
      const uint32_t a = dst.dst_v4();
      for (uint32_t i = 0; i < v4_count; ++i) {
        if (v4[i].contains(a)) return true;
      }
      return false;
    }
    if (dst.ip_version == 6) {
      for (uint32_t i = 0; i < v6_count; ++i) {
        if (v6[i].contains(dst.dst)) return true;
      }
    }
    return false;
  }

  bool add_v4(uint32_t network, uint32_t mask) noexcept {
    if (v4_count >= v4.size()) return false;
    v4[v4_count++] = PrefixV4{network & mask, mask};
    return true;
  }
  bool add_v6(const IpAddr& network, uint8_t bits) noexcept {
    if (v6_count >= v6.size()) return false;
    // Store pre-masked so contains() is a plain compare.
    PrefixV6 masked{};
    masked.bits = bits;
    int remaining = bits;
    for (size_t i = 0; i < network.size(); ++i) {
      const int take = remaining >= 8 ? 8 : (remaining > 0 ? remaining : 0);
      const uint8_t m = take == 0 ? 0 : static_cast<uint8_t>(0xFF << (8 - take));
      masked.network[i] = network[i] & m;
      remaining -= 8;
    }
    v6[v6_count++] = masked;
    return true;
  }
};

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

struct SecurityConfig {
  bool enabled = false;              ///< master gate; off = one predictable branch
  bool detect_nested = true;         ///< Finding 1: GTP-U-in-GTP-U
  bool detect_inner_cp = true;       ///< Findings 2/4: inner CP protocol / destination
  bool check_source_binding = true;  ///< Finding 3a / A2: inner source vs bound UE IP
  bool detect_enumeration = true;    ///< Finding 3b: TEID probing (reporter-side)
  /// Nesting up to this depth is reported but tolerated; beyond it, a distinct
  /// alert fires. Default 1 = single encapsulation layer, per the paper's
  /// recommended UPF mitigation ("reject beyond a single encapsulation layer").
  uint8_t max_encap_depth = 1;
  CpAddressSet cp_addrs{};

  /// Enumeration heuristic (reporter thread): a source that probes this many
  /// distinct unknown/nested TEIDs within the window is flagged.
  uint32_t enum_distinct_teids = 32;
  uint64_t enum_window_ns = 10'000'000'000ULL;  // 10 s
};

// ---------------------------------------------------------------------------
// SecurityEvent — what crosses the ring to the reporter
// ---------------------------------------------------------------------------

/// POD alert. One is emitted when a packet trips any security bit; the ring
/// drops under overload (drop-and-count, like every other queue here), while
/// the per-flag counters in stats are always bumped.
struct SecurityEvent {
  uint64_t ts_ns = 0;
  uint32_t outer_src_ip = 0;  ///< peer that sent the frame (enumeration attribution)
  uint32_t outer_dst_ip = 0;
  uint32_t outer_teid = 0;
  uint32_t inner_teid = 0;    ///< innermost GTP-U TEID, when nested
  uint32_t inner_src_ip = 0;  ///< innermost inner-IP source (IPv4)
  uint32_t inner_dst_ip = 0;  ///< innermost inner-IP destination (IPv4)
  uint32_t bound_ue_ip = 0;   ///< UE IP the TEID is bound to, for a source-spoof alert
  uint16_t inner_src_port = 0;
  uint16_t inner_dst_port = 0;
  uint16_t flags = 0;  ///< SecFlag bitmask
  uint8_t inner_proto = 0;
  uint8_t encap_depth = 0;
  uint8_t inner_ip_version = 0;
  uint8_t _pad[3] = {};
};

static_assert(std::is_trivially_copyable_v<SecurityEvent>);

// ---------------------------------------------------------------------------
// Inner-protocol classifier — pure, header-only
// ---------------------------------------------------------------------------

/// Map an (already parsed) inner tuple to its control-protocol bit, if any.
/// Checks both ports because a monitor sees requests and responses.
[[nodiscard]] inline uint16_t classify_inner_cp_proto(const FiveTuple& t) noexcept {
  if (!t.ports_valid) return 0;
  const auto match = [&](uint16_t port) noexcept {
    return t.dst_port == port || t.src_port == port;
  };
  if (t.proto == static_cast<uint8_t>(IpProto::kSctp) && match(kNgapSctpPort)) {
    return kSecInnerCpProtoNgap;
  }
  if (t.proto == static_cast<uint8_t>(IpProto::kUdp)) {
    if (match(kPfcpUdpPort)) return kSecInnerCpProtoPfcp;
    if (match(kGtpcUdpPort)) return kSecInnerCpProtoGtpc;
  }
  return 0;
}

/// True when parse_ip resolved the protocol to an IPv6 extension-header type
/// rather than a transport — i.e. the chain-length cap was hit and inspection
/// gave up. A silent give-up is the classic evadable blind spot, so it is made
/// loud rather than swallowed.
[[nodiscard]] inline bool inspection_incomplete(const IpPacket& p) noexcept {
  if (!p.valid) return false;
  switch (static_cast<IpProto>(p.tuple.proto)) {
    case IpProto::kHopByHop:
    case IpProto::kIpv6Route:
    case IpProto::kIpv6Dest:
    case IpProto::kIpv6Frag:
    case IpProto::kAh: return true;
    default: return false;
  }
}

// ---------------------------------------------------------------------------
// CIDR parsing for config (control plane only — never on the packet path)
// ---------------------------------------------------------------------------

/// Parse "a.b.c.d/n" or "v6::/n" into the set. Returns false on malformed input.
[[nodiscard]] bool parse_cidr_into(std::string_view cidr, CpAddressSet& out);

/// Load control-plane ranges from a file, one CIDR per line ('#' comments).
struct CpLoadResult {
  size_t added = 0;
  size_t skipped = 0;
  std::string error;
  [[nodiscard]] bool ok() const noexcept { return error.empty(); }
};
[[nodiscard]] CpLoadResult load_cp_addresses(const std::string& path, CpAddressSet& out);

/// Render a security alert as one NDJSON line (no trailing newline). `extra`,
/// when non-empty, is spliced in as additional JSON fields (used to attach the
/// enumeration verdict). Allocates — reporter thread only, never the hot path.
[[nodiscard]] std::string security_event_ndjson(const SecurityEvent& se,
                                                std::string_view extra = {});

}  // namespace gtpm
