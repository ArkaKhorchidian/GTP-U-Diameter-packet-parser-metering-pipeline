// SPDX-License-Identifier: MIT
//
// Detection tests for the tunnel-abuse attacks in Shaik/Jaschek/Seifert,
// "Uncovering hidden paths in 5G core" (ACM CCS '25). Each adversarial frame is
// constructed offline (via synth.hpp, the same place the malformed-frame parser
// tests are built) and replayed through this repo's own ingest path and
// metering engine. Nothing here transmits or targets a live network.
//
// The mapping to the paper:
//   A1 (UE-to-UE injection) / protocol tunneling  -> nested-GTP-U detection
//   A2 (charging-fraud reflection)                -> source-binding check
//   NBB (boundary bridging to AMF/SMF)            -> inner-CP-proto + inner-CP-dest
//   T1 (TEID enumeration)                         -> enumeration detector
//   evasion via IPv6 ext-header cap               -> inspection-incomplete flag
#include "gtpm/security.hpp"

#include "gtpm/enum_detector.hpp"
#include "gtpm/meter.hpp"
#include "gtpm/pipeline.hpp"
#include "gtpm/synth.hpp"
#include "test_harness.hpp"

using namespace gtpm;
using synth::Buf;

namespace {

Bytes view(const Buf& b) {
  return Bytes(b.data(), b.size());
}

SecurityConfig on() {
  SecurityConfig sc;
  sc.enabled = true;
  sc.max_encap_depth = 1;
  // AMF/SMF management range used across the fixtures.
  sc.cp_addrs.add_v4(synth::ipv4(10, 100, 200, 0), 0xFFFFFF00u);  // 10.100.200.0/24
  return sc;
}

IngestConfig ingest_cfg() {
  IngestConfig ic;
  ic.security = on();
  return ic;
}

// A plain, single-layer G-PDU carrying inner IPv4/UDP — the baseline that must
// never trip any bit.
Buf benign_frame(uint32_t teid, uint32_t inner_src = synth::ipv4(10, 45, 0, 1),
                 uint32_t inner_dst = synth::ipv4(93, 184, 216, 34)) {
  synth::UdpSpec s;
  s.src_ip = inner_src;
  s.dst_ip = inner_dst;
  s.dst_port = 443;
  const Buf inner = synth::build_ipv4_udp(s, view(synth::filler(64)));
  synth::GtpuSpec gs;
  gs.teid = teid;
  return synth::build_gtpu_frame(gs, view(inner));
}

}  // namespace

// ---------------------------------------------------------------------------
// Finding 1 — nested GTP-U (protocol tunneling, A1/A2 substrate)
// ---------------------------------------------------------------------------

TEST("security/benign_traffic_trips_nothing") {
  SpscRing<MeterEvent> ring(256);
  SpscRing<SecurityEvent> sec(256);
  Ingest ing(&ring, nullptr, ingest_cfg());
  ing.set_security_sink(&sec);

  for (int i = 0; i < 100; ++i) {
    const Buf f = benign_frame(0x1000 + static_cast<uint32_t>(i));
    CHECK_EQ(ing.process_frame(view(f), 1000 + static_cast<uint64_t>(i)), FrameOutcome::kMetered);
  }
  CHECK_EQ(ing.stats().sec_alerts, 0ULL);
  CHECK_EQ(ing.stats().sec_nested_gtpu, 0ULL);
  CHECK(sec.empty_approx());
}

TEST("security/detects_gtpu_in_gtpu") {
  SpscRing<MeterEvent> ring(256);
  SpscRing<SecurityEvent> sec(256);
  Ingest ing(&ring, nullptr, ingest_cfg());
  ing.set_security_sink(&sec);

  // Innermost real payload, wrapped in an inner GTPH (victim TEID), wrapped in
  // the outer GTPH the gNodeB would add.
  const Buf innermost = synth::build_ipv4_udp({}, view(synth::filler(40)));
  const Buf inner_gtph = synth::build_nested_inner(0x4444, view(innermost));
  synth::GtpuSpec outer;
  outer.teid = 0x1000;  // attacker's own tunnel
  const Buf frame = synth::build_gtpu_frame(outer, view(inner_gtph));

  CHECK_EQ(ing.process_frame(view(frame), 1), FrameOutcome::kMetered);
  CHECK_EQ(ing.stats().sec_nested_gtpu, 1ULL);
  CHECK_EQ(ing.stats().sec_encap_depth_exceeded, 1ULL);  // depth 2 > max 1

  SecurityEvent se;
  REQUIRE(sec.try_pop(se));
  CHECK(se.flags & kSecNestedGtpu);
  CHECK_EQ(se.outer_teid, 0x1000u);
  CHECK_EQ(se.inner_teid, 0x4444u);
  CHECK_EQ(se.encap_depth, 2);
}

TEST("security/nesting_within_bound_is_reported_but_not_exceeded") {
  SpscRing<MeterEvent> ring(256);
  SpscRing<SecurityEvent> sec(256);
  IngestConfig ic = ingest_cfg();
  ic.security.max_encap_depth = 2;  // tolerate one layer of nesting
  Ingest ing(&ring, nullptr, ic);
  ing.set_security_sink(&sec);

  const Buf innermost = synth::build_ipv4_udp({}, view(synth::filler(20)));
  const Buf inner_gtph = synth::build_nested_inner(0x4444, view(innermost));
  synth::GtpuSpec outer;
  outer.teid = 0x1000;
  const Buf frame = synth::build_gtpu_frame(outer, view(inner_gtph));

  CHECK_EQ(ing.process_frame(view(frame), 1), FrameOutcome::kMetered);
  CHECK_EQ(ing.stats().sec_nested_gtpu, 1ULL);
  CHECK_EQ(ing.stats().sec_encap_depth_exceeded, 0ULL);  // depth 2 == max 2
}

TEST("security/depth_bound_terminates_on_deeply_nested_frame") {
  // A hostile stack of many GTP-U layers must not spin the parser: the loop is
  // hard-capped at kMaxInspectDepth regardless of config.
  SpscRing<MeterEvent> ring(256);
  Ingest ing(&ring, nullptr, ingest_cfg());

  Buf cur = synth::build_ipv4_udp({}, view(synth::filler(8)));
  for (int layer = 0; layer < kMaxInspectDepth + 4; ++layer) {
    cur = synth::build_nested_inner(0x5000 + static_cast<uint32_t>(layer), view(cur));
  }
  synth::GtpuSpec outer;
  outer.teid = 0x1000;
  const Buf frame = synth::build_gtpu_frame(outer, view(cur));

  CHECK_EQ(ing.process_frame(view(frame), 1), FrameOutcome::kMetered);
  CHECK_EQ(ing.stats().sec_encap_depth_exceeded, 1ULL);
}

TEST("security/disabled_by_default_costs_nothing") {
  SpscRing<MeterEvent> ring(256);
  Ingest ing(&ring, nullptr);  // default config: security off
  const Buf innermost = synth::build_ipv4_udp({}, view(synth::filler(20)));
  const Buf inner_gtph = synth::build_nested_inner(0x4444, view(innermost));
  synth::GtpuSpec outer;
  outer.teid = 0x1000;
  const Buf frame = synth::build_gtpu_frame(outer, view(inner_gtph));
  CHECK_EQ(ing.process_frame(view(frame), 1), FrameOutcome::kMetered);
  CHECK_EQ(ing.stats().sec_nested_gtpu, 0ULL);  // detection off, no work done
}

// ---------------------------------------------------------------------------
// Findings 2 + 4 — boundary bridging (inner CP protocol + inner CP destination)
// ---------------------------------------------------------------------------

TEST("security/detects_inner_pfcp_to_control_plane") {
  SpscRing<MeterEvent> ring(256);
  SpscRing<SecurityEvent> sec(256);
  Ingest ing(&ring, nullptr, ingest_cfg());
  ing.set_security_sink(&sec);

  // Inner UDP:8805 (PFCP) addressed to the SMF management range.
  synth::UdpSpec s;
  s.src_ip = synth::ipv4(10, 45, 0, 1);
  s.dst_ip = synth::ipv4(10, 100, 200, 5);  // inside 10.100.200.0/24
  s.dst_port = kPfcpUdpPort;
  const Buf inner = synth::build_ipv4_udp(s, view(synth::filler(48)));
  synth::GtpuSpec gs;
  gs.teid = 0x1000;
  const Buf frame = synth::build_gtpu_frame(gs, view(inner));

  CHECK_EQ(ing.process_frame(view(frame), 1), FrameOutcome::kMetered);
  CHECK_EQ(ing.stats().sec_inner_cp_proto, 1ULL);
  CHECK_EQ(ing.stats().sec_inner_cp_dest, 1ULL);
  CHECK_EQ(ing.stats().sec_boundary_bridge, 1ULL);

  SecurityEvent se;
  REQUIRE(sec.try_pop(se));
  CHECK(se.flags & kSecInnerCpProtoPfcp);
  CHECK(se.flags & kSecInnerCpDest);
  CHECK(is_boundary_bridge(se.flags));
}

TEST("security/detects_inner_ngap_over_sctp") {
  SpscRing<MeterEvent> ring(256);
  Ingest ing(&ring, nullptr, ingest_cfg());

  synth::UdpSpec s;  // reused for src/dst/ports
  s.src_ip = synth::ipv4(10, 45, 0, 1);
  s.dst_ip = synth::ipv4(10, 100, 200, 2);  // AMF, in the CP range
  s.dst_port = kNgapSctpPort;
  const Buf inner = synth::build_ipv4_sctp(s, view(synth::filler(32)));
  synth::GtpuSpec gs;
  gs.teid = 0x1000;
  const Buf frame = synth::build_gtpu_frame(gs, view(inner));

  CHECK_EQ(ing.process_frame(view(frame), 1), FrameOutcome::kMetered);
  CHECK_EQ(ing.stats().sec_inner_cp_proto, 1ULL);
  CHECK_EQ(ing.stats().sec_boundary_bridge, 1ULL);
}

TEST("security/inner_cp_proto_to_non_cp_dest_is_weaker_signal") {
  // PFCP-looking traffic to an ordinary address: the protocol bit fires, but
  // not the boundary-bridge conjunction, which is the low-false-positive one.
  SpscRing<MeterEvent> ring(256);
  Ingest ing(&ring, nullptr, ingest_cfg());
  synth::UdpSpec s;
  s.dst_ip = synth::ipv4(8, 8, 8, 8);  // not in any CP range
  s.dst_port = kPfcpUdpPort;
  const Buf inner = synth::build_ipv4_udp(s, view(synth::filler(16)));
  synth::GtpuSpec gs;
  gs.teid = 0x1000;
  const Buf frame = synth::build_gtpu_frame(gs, view(inner));

  CHECK_EQ(ing.process_frame(view(frame), 1), FrameOutcome::kMetered);
  CHECK_EQ(ing.stats().sec_inner_cp_proto, 1ULL);
  CHECK_EQ(ing.stats().sec_boundary_bridge, 0ULL);
}

TEST("security/nested_boundary_bridge_classifies_innermost") {
  // The NBB target is in the *innermost* header; the detector must peel to it.
  SpscRing<MeterEvent> ring(256);
  SpscRing<SecurityEvent> sec(256);
  Ingest ing(&ring, nullptr, ingest_cfg());
  ing.set_security_sink(&sec);

  synth::UdpSpec s;
  s.dst_ip = synth::ipv4(10, 100, 200, 7);
  s.dst_port = kPfcpUdpPort;
  const Buf innermost = synth::build_ipv4_udp(s, view(synth::filler(24)));
  const Buf inner_gtph = synth::build_nested_inner(0x4444, view(innermost));
  synth::GtpuSpec outer;
  outer.teid = 0x1000;
  const Buf frame = synth::build_gtpu_frame(outer, view(inner_gtph));

  CHECK_EQ(ing.process_frame(view(frame), 1), FrameOutcome::kMetered);
  SecurityEvent se;
  REQUIRE(sec.try_pop(se));
  CHECK(se.flags & kSecNestedGtpu);
  CHECK(se.flags & kSecInnerCpProtoPfcp);  // read from the peeled innermost
  CHECK(se.flags & kSecInnerCpDest);
}

// ---------------------------------------------------------------------------
// Finding 3a / A2 — source-binding (charging-fraud reflection)
// ---------------------------------------------------------------------------

TEST("security/spoofed_inner_source_is_not_billed") {
  MeterConfig mc;
  mc.max_subscribers = 64;
  mc.teid_table_capacity = 256;
  mc.flow_table_capacity = 256;
  mc.security = on();
  MeterEngine m(mc);
  SpscRing<SecurityEvent> sec(64);
  m.set_security_sink(&sec);

  // The victim's session: uplink TEID 100 is bound to UE IP 10.45.0.7.
  SessionSpec s;
  s.imsi = 1;
  s.ul_teid = 100;
  s.dl_teid = 200;
  s.ue_ipv4 = synth::ipv4(10, 45, 0, 7);
  const size_t idx = m.install_session(s, 0);
  REQUIRE(idx != SIZE_MAX);

  // A packet on the victim's uplink TEID but sourced from someone else's IP:
  // the reflection primitive. It must be alerted and NOT billed to the victim.
  MeterEvent ev;
  ev.teid = 100;
  ev.bytes = 860;  // an amplified DNS response, per the paper's example
  ev.ip_version = 4;
  ev.src_ip = synth::ipv4(1, 2, 3, 4);  // not the victim
  ev.flags = kFlagInnerParsed;
  m.apply(ev);

  CHECK_EQ(m.stats().source_spoof_events, 1ULL);
  CHECK_EQ(m.stats().source_spoof_bytes, 860ULL);
  CHECK_EQ(m.counters(idx).ul_bytes, 0ULL);  // the victim is not charged

  SecurityEvent se;
  REQUIRE(sec.try_pop(se));
  CHECK(se.flags & kSecSourceSpoof);
  CHECK_EQ(se.bound_ue_ip, synth::ipv4(10, 45, 0, 7));
  CHECK_EQ(se.inner_src_ip, synth::ipv4(1, 2, 3, 4));
}

TEST("security/legitimate_inner_source_is_billed_normally") {
  MeterConfig mc;
  mc.max_subscribers = 64;
  mc.teid_table_capacity = 256;
  mc.flow_table_capacity = 256;
  mc.security = on();
  MeterEngine m(mc);

  SessionSpec s;
  s.imsi = 1;
  s.ul_teid = 100;
  s.dl_teid = 200;
  s.ue_ipv4 = synth::ipv4(10, 45, 0, 7);
  const size_t idx = m.install_session(s, 0);

  MeterEvent ev;
  ev.teid = 100;
  ev.bytes = 500;
  ev.ip_version = 4;
  ev.src_ip = synth::ipv4(10, 45, 0, 7);  // the real UE
  ev.flags = kFlagInnerParsed;
  m.apply(ev);

  CHECK_EQ(m.stats().source_spoof_events, 0ULL);
  CHECK_EQ(m.counters(idx).ul_bytes, 500ULL);
}

TEST("security/downlink_source_is_not_checked") {
  // On the downlink the inner source is the remote peer, not the UE, so the
  // binding check must not fire — it would false-positive on every packet.
  MeterConfig mc;
  mc.max_subscribers = 64;
  mc.teid_table_capacity = 256;
  mc.flow_table_capacity = 256;
  mc.security = on();
  MeterEngine m(mc);

  SessionSpec s;
  s.imsi = 1;
  s.ul_teid = 100;
  s.dl_teid = 200;
  s.ue_ipv4 = synth::ipv4(10, 45, 0, 7);
  const size_t idx = m.install_session(s, 0);

  MeterEvent ev;
  ev.teid = 200;  // downlink
  ev.bytes = 1400;
  ev.ip_version = 4;
  ev.src_ip = synth::ipv4(93, 184, 216, 34);  // a content server, correctly
  ev.flags = kFlagInnerParsed;
  m.apply(ev);

  CHECK_EQ(m.stats().source_spoof_events, 0ULL);
  CHECK_EQ(m.counters(idx).dl_bytes, 1400ULL);
}

// ---------------------------------------------------------------------------
// Finding 3b / T1 — TEID enumeration
// ---------------------------------------------------------------------------

TEST("security/enumeration_detector_fires_on_sequential_probing") {
  SecurityConfig sc = on();
  sc.enum_distinct_teids = 32;
  EnumDetector det(sc);

  const uint32_t attacker = synth::ipv4(10, 45, 0, 99);
  bool fired = false;
  uint32_t distinct_at_fire = 0;
  bool sequential_at_fire = false;
  for (uint32_t t = 1; t <= 40; ++t) {
    SecurityEvent se;
    se.ts_ns = t * 1'000'000ULL;  // 1 ms apart, well inside the window
    se.outer_src_ip = attacker;
    se.outer_teid = t;  // incrementing — the T1 signature
    se.flags = kSecUnknownTeid;
    const EnumVerdict v = det.observe(se);
    if (v.fire) {
      fired = true;
      distinct_at_fire = v.distinct;
      sequential_at_fire = v.sequential;
    }
  }
  CHECK(fired);
  CHECK_EQ(distinct_at_fire, 32u);
  CHECK(sequential_at_fire);
}

TEST("security/enumeration_fires_once_per_source_per_window") {
  SecurityConfig sc = on();
  sc.enum_distinct_teids = 8;
  EnumDetector det(sc);
  const uint32_t attacker = synth::ipv4(10, 45, 0, 99);
  int fires = 0;
  for (uint32_t t = 1; t <= 100; ++t) {
    SecurityEvent se;
    se.ts_ns = t * 1'000'000ULL;
    se.outer_src_ip = attacker;
    se.outer_teid = t;
    se.flags = kSecUnknownTeid;
    if (det.observe(se).fire) ++fires;
  }
  CHECK_EQ(fires, 1);  // not once per probe
}

TEST("security/normal_unknown_teid_noise_does_not_fire") {
  // A handful of unknown TEIDs from many different sources (ordinary churn) is
  // not enumeration.
  SecurityConfig sc = on();
  sc.enum_distinct_teids = 32;
  EnumDetector det(sc);
  int fires = 0;
  for (uint32_t i = 0; i < 200; ++i) {
    SecurityEvent se;
    se.ts_ns = i * 1'000'000ULL;
    se.outer_src_ip = synth::ipv4(10, 45, 0, static_cast<uint8_t>(i % 200));  // spread out
    se.outer_teid = i * 7 + 1;
    se.flags = kSecUnknownTeid;
    if (det.observe(se).fire) ++fires;
  }
  CHECK_EQ(fires, 0);
}

TEST("security/enumeration_resets_after_the_window") {
  SecurityConfig sc = on();
  sc.enum_distinct_teids = 32;
  sc.enum_window_ns = 1'000'000'000ULL;  // 1 s
  EnumDetector det(sc);
  const uint32_t attacker = synth::ipv4(10, 45, 0, 99);

  // 20 probes, then a gap longer than the window, then 20 more: neither burst
  // crosses 32, so nothing fires.
  int fires = 0;
  for (uint32_t t = 1; t <= 20; ++t) {
    SecurityEvent se;
    se.ts_ns = t * 1'000'000ULL;
    se.outer_src_ip = attacker;
    se.outer_teid = t;
    se.flags = kSecUnknownTeid;
    if (det.observe(se).fire) ++fires;
  }
  for (uint32_t t = 1; t <= 20; ++t) {
    SecurityEvent se;
    se.ts_ns = 5'000'000'000ULL + t * 1'000'000ULL;  // new window
    se.outer_src_ip = attacker;
    se.outer_teid = 1000 + t;
    se.flags = kSecUnknownTeid;
    if (det.observe(se).fire) ++fires;
  }
  CHECK_EQ(fires, 0);
}

// ---------------------------------------------------------------------------
// Evasion — the parser giving up must be loud
// ---------------------------------------------------------------------------

TEST("security/incomplete_ipv6_inspection_is_flagged") {
  SpscRing<MeterEvent> ring(256);
  SpscRing<SecurityEvent> sec(256);
  Ingest ing(&ring, nullptr, ingest_cfg());
  ing.set_security_sink(&sec);

  // An inner IPv6 packet with a chain of hop-by-hop extension headers longer
  // than the parser's cap: parse_ip resolves proto to an ext-header type, which
  // the detector reads as "inspection incomplete" rather than silently passing.
  Buf ip;
  synth::put_be32(ip, 0x60000000);
  const uint16_t payload_len = static_cast<uint16_t>(8 * (kMaxIpv6ExtHeaders + 2));
  synth::put_be16(ip, payload_len);
  ip.push_back(static_cast<uint8_t>(IpProto::kHopByHop));  // next header
  ip.push_back(64);
  for (int i = 0; i < 32; ++i) ip.push_back(static_cast<uint8_t>(i));  // src+dst
  for (int h = 0; h < kMaxIpv6ExtHeaders + 2; ++h) {
    ip.push_back(static_cast<uint8_t>(IpProto::kHopByHop));  // keep chaining
    ip.push_back(0);                                         // 8-byte header
    for (int i = 0; i < 6; ++i) ip.push_back(0);
  }
  synth::GtpuSpec gs;
  gs.teid = 0x1000;
  const Buf frame = synth::build_gtpu_frame(gs, view(ip));

  CHECK_EQ(ing.process_frame(view(frame), 1), FrameOutcome::kMetered);
  CHECK_EQ(ing.stats().sec_inspection_incomplete, 1ULL);
  SecurityEvent se;
  REQUIRE(sec.try_pop(se));
  CHECK(se.flags & kSecInspectionIncomplete);
}

// ---------------------------------------------------------------------------
// CIDR config
// ---------------------------------------------------------------------------

TEST("security/cidr_parsing") {
  CpAddressSet set;
  CHECK(parse_cidr_into("10.100.200.0/24", set));
  CHECK(parse_cidr_into("192.168.1.1", set));  // bare host = /32
  CHECK(parse_cidr_into("2001:db8::/32", set));
  CHECK(!parse_cidr_into("not-an-ip", set));
  CHECK(!parse_cidr_into("10.0.0.0/99", set));

  FiveTuple t;
  t.ip_version = 4;
  auto set_dst = [&t](uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    t.dst[0] = a;
    t.dst[1] = b;
    t.dst[2] = c;
    t.dst[3] = d;
  };
  set_dst(10, 100, 200, 55);
  CHECK(set.contains(t));
  set_dst(10, 100, 201, 1);
  CHECK(!set.contains(t));
  set_dst(192, 168, 1, 1);
  CHECK(set.contains(t));
}

// ---------------------------------------------------------------------------
// End to end through the runtime — the attack traffic reaches the alert file
// ---------------------------------------------------------------------------

TEST("security/pipeline_metered_totals_unchanged_by_benign_detection") {
  // Turning detection on must not change what a benign run meters.
  SpscRing<MeterEvent> ring(4096);
  Ingest secure(&ring, nullptr, ingest_cfg());
  MeterConfig mc;
  mc.max_subscribers = 128;
  mc.teid_table_capacity = 512;
  mc.flow_table_capacity = 512;
  MeterEngine m(mc);
  SessionSpec s;
  s.imsi = 1;
  s.ul_teid = 0x1000;
  s.dl_teid = 0x1001;
  const size_t idx = m.install_session(s, 0);

  uint64_t expected = 0;
  for (int i = 0; i < 200; ++i) {
    const Buf f = benign_frame(0x1000);
    (void)secure.process_frame(view(f), 1000 + static_cast<uint64_t>(i));
    expected += 64 + 20 + 8;
  }
  MeterEvent ev;
  while (ring.try_pop(ev)) m.apply(ev);

  CHECK_EQ(m.counters(idx).ul_bytes, expected);
  CHECK_EQ(secure.stats().sec_alerts, 0ULL);
}

GTPM_TEST_MAIN()
