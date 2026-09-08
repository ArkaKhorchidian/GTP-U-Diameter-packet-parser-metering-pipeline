// SPDX-License-Identifier: MIT
//
// Control-plane-only helpers for the security layer: CIDR parsing and the
// control-plane address file loader. None of this runs on the packet path.
#include "gtpm/security.hpp"

#include <arpa/inet.h>

#include <cstring>
#include <fstream>
#include <string>

#include "gtpm/byte_order.hpp"
#include "gtpm/clock.hpp"

namespace gtpm {

namespace {

[[nodiscard]] std::string trim(std::string_view s) {
  size_t b = 0;
  size_t e = s.size();
  while (b < e && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r')) ++b;
  while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r')) --e;
  return std::string(s.substr(b, e - b));
}

}  // namespace

bool parse_cidr_into(std::string_view cidr, CpAddressSet& out) {
  const std::string text = trim(cidr);
  if (text.empty()) return false;

  const size_t slash = text.find('/');
  const std::string addr = text.substr(0, slash);
  long bits = -1;
  if (slash != std::string::npos) {
    const std::string bits_str = text.substr(slash + 1);
    if (bits_str.empty()) return false;
    char* end = nullptr;
    bits = std::strtol(bits_str.c_str(), &end, 10);
    if (end == bits_str.c_str() || *end != '\0') return false;
  }

  if (addr.find(':') != std::string::npos) {
    IpAddr v6{};
    if (::inet_pton(AF_INET6, addr.c_str(), v6.data()) != 1) return false;
    const uint8_t prefix = bits < 0 ? 128 : static_cast<uint8_t>(bits);
    if (prefix > 128) return false;
    return out.add_v6(v6, prefix);
  }

  in_addr v4{};
  if (::inet_pton(AF_INET, addr.c_str(), &v4) != 1) return false;
  const uint32_t host = load_be32(reinterpret_cast<const uint8_t*>(&v4.s_addr));
  const int prefix = bits < 0 ? 32 : static_cast<int>(bits);
  if (prefix < 0 || prefix > 32) return false;
  const uint32_t mask = prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - prefix));
  return out.add_v4(host, mask);
}

CpLoadResult load_cp_addresses(const std::string& path, CpAddressSet& out) {
  CpLoadResult result;
  std::ifstream in(path);
  if (!in) {
    result.error = "cannot open control-plane address file: " + path;
    return result;
  }
  std::string line;
  while (std::getline(in, line)) {
    const std::string t = trim(line);
    if (t.empty() || t[0] == '#') continue;
    if (parse_cidr_into(t, out)) {
      ++result.added;
    } else {
      ++result.skipped;
    }
  }
  return result;
}

}  // namespace gtpm

namespace gtpm {

namespace {

void append_flags(std::string& out, uint16_t flags) {
  static constexpr SecFlag kAll[] = {
      kSecNestedGtpu,           kSecEncapDepthExceeded, kSecInnerCpProtoNgap,
      kSecInnerCpProtoPfcp,     kSecInnerCpProtoGtpc,   kSecInnerCpDest,
      kSecInspectionIncomplete, kSecSourceSpoof,        kSecUnknownTeid};
  bool first = true;
  for (SecFlag f : kAll) {
    if (!(flags & f)) continue;
    if (!first) out += ',';
    out += '"';
    out += sec_flag_name(f);
    out += '"';
    first = false;
  }
}

std::string ipv4_str(uint32_t addr) {
  char buf[16];
  std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", (addr >> 24) & 0xFF, (addr >> 16) & 0xFF,
                (addr >> 8) & 0xFF, addr & 0xFF);
  return buf;
}

}  // namespace

std::string security_event_ndjson(const SecurityEvent& se, std::string_view extra) {
  std::string out;
  out.reserve(320);
  char buf[512];
  int n = std::snprintf(buf, sizeof(buf), R"({"ts":"%s","kind":"%s","flags":[)",
                        format_rfc3339(se.ts_ns).c_str(),
                        is_boundary_bridge(se.flags)   ? "boundary-bridge"
                        : (se.flags & kSecSourceSpoof) ? "source-spoof"
                        : (se.flags & kSecNestedGtpu)  ? "nested-gtpu"
                        : (se.flags & kSecUnknownTeid) ? "unknown-teid"
                                                       : "anomaly");
  out.append(buf, static_cast<size_t>(n));
  append_flags(out, se.flags);
  n = std::snprintf(buf, sizeof(buf),
                    R"(],"outer_src":"%s","outer_dst":"%s","outer_teid":%u,"inner_teid":%u,)"
                    R"("encap_depth":%u,"inner_src":"%s","inner_dst":"%s","inner_proto":%u,)"
                    R"("inner_src_port":%u,"inner_dst_port":%u,"bound_ue_ip":"%s")",
                    ipv4_str(se.outer_src_ip).c_str(), ipv4_str(se.outer_dst_ip).c_str(),
                    se.outer_teid, se.inner_teid, se.encap_depth,
                    se.inner_ip_version == 4 ? ipv4_str(se.inner_src_ip).c_str() : "-",
                    se.inner_ip_version == 4 ? ipv4_str(se.inner_dst_ip).c_str() : "-",
                    se.inner_proto, se.inner_src_port, se.inner_dst_port,
                    se.bound_ue_ip != 0 ? ipv4_str(se.bound_ue_ip).c_str() : "-");
  out.append(buf, static_cast<size_t>(n));
  if (!extra.empty()) {
    out += ',';
    out.append(extra);
  }
  out += '}';
  return out;
}

}  // namespace gtpm
