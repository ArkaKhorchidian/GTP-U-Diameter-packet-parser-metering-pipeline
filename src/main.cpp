// SPDX-License-Identifier: MIT
//
// gtp-meter: parse GTP-U and Diameter from a capture or a live interface,
// meter per subscriber, emit usage records, and expose live counters.
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "gtpm/clock.hpp"
#include "gtpm/reporter.hpp"
#include "gtpm/runtime.hpp"
#include "gtpm/security.hpp"
#include "gtpm/session.hpp"
#include "gtpm/source.hpp"

namespace {

std::atomic<bool> g_stop{false};

void on_signal(int) {
  g_stop.store(true, std::memory_order_release);
}

void usage() {
  std::printf(R"(gtp-meter - GTP-U / Diameter metering pipeline

USAGE
  gtp-meter --pcap FILE [options]
  gtp-meter --interface IFACE [options]

INPUT
  --pcap FILE             replay a capture (loaded into memory first)
  --interface IFACE       live capture (needs CAP_NET_RAW / root)
  --loops N               replay the capture N times, 0 = forever (default 1)
  --max-pps N             throttle replay to N packets per second (default: full speed)

SESSIONS
  --sessions FILE         CSV session table: imsi,ul_teid,dl_teid,rating_group,msisdn,apn
  --learn-teids           create a subscriber for any unseen TEID (replay convenience)

OUTPUT
  --records FILE          append NDJSON usage records to FILE
  --http PORT             serve /metrics, /stats, /subscribers, /flows on PORT
  --http-bind ADDR        bind address for --http (default 127.0.0.1)
  --report-interval SEC   usage record interval (default 10)
  --volume-threshold MB   emit a record after this much unreported volume (default 100)
  --quiet                 suppress the periodic progress line

TUNING
  --ring-size N           meter ring entries, rounded to a power of two (default 65536)
  --ingest-cpu N          pin the ingest thread to CPU N
  --meter-cpu N           pin the metering thread to CPU N
  --reporter-cpu N        pin the reporter thread to CPU N
  --no-flows              disable the per-flow table
  --no-latency            disable end-to-end latency sampling
  --busy-poll             metering thread spins instead of sleeping when idle
                          (lower tail latency, burns a core)
  --latency-sample N      sample 1 event in N for latency (default 8)

SECURITY (tunnel-abuse detection, CCS '25 — off by default)
  --security              enable GTP-U-in-GTP-U, boundary-bridging, source-spoof
                          and TEID-enumeration detection
  --max-encap-depth N     alert on GTP-U nesting deeper than N (default 1)
  --cp-range CIDR         a control-plane address range (AMF/SMF/UPF mgmt);
                          repeatable. Inner traffic aimed here is boundary-bridging
  --cp-ranges FILE        load control-plane ranges from a file, one CIDR per line
  --security-log FILE     append NDJSON security alerts to FILE

  -h, --help              this message
)");
}

bool parse_u64_arg(const char* value, uint64_t& out) {
  if (value == nullptr || *value == '\0') return false;
  // strtoull accepts a leading '-' (wrapping to a huge value) and saturates on
  // overflow; neither is a number the user meant.
  if (*value == '-') return false;
  char* end = nullptr;
  errno = 0;
  const unsigned long long parsed = std::strtoull(value, &end, 0);
  if (end == value || (end != nullptr && *end != '\0') || errno == ERANGE) return false;
  out = parsed;
  return true;
}

/// Parse a numeric option and require it to lie in [lo, hi]. Values are later
/// narrowed (port to uint16_t, depth to uint8_t, loops to uint32_t) or scaled
/// (seconds to ns, MB to bytes), so out-of-range input would silently become a
/// different setting instead of an error.
bool parse_ranged_arg(const char* name, const char* value, uint64_t lo, uint64_t hi,
                      uint64_t& out) {
  uint64_t v = 0;
  if (!parse_u64_arg(value, v) || v < lo || v > hi) {
    std::fprintf(stderr, "gtp-meter: %s must be an integer in [%llu, %llu], got '%s'\n", name,
                 static_cast<unsigned long long>(lo), static_cast<unsigned long long>(hi),
                 value == nullptr ? "" : value);
    return false;
  }
  out = v;
  return true;
}

struct Options {
  std::string pcap_path;
  std::string interface;
  std::string sessions_path;
  std::string records_path;
  std::string http_bind = "127.0.0.1";
  uint64_t loops = 1;
  uint64_t max_pps = 0;
  uint64_t http_port = 0;
  uint64_t report_interval_s = 10;
  uint64_t volume_threshold_mb = 100;
  uint64_t ring_size = 1u << 16;
  uint64_t latency_sample = 8;
  int ingest_cpu = -1;
  int meter_cpu = -1;
  int reporter_cpu = -1;
  bool learn_teids = false;
  bool track_flows = true;
  bool measure_latency = true;
  bool quiet = false;
  bool busy_poll = false;
  bool security = false;
  uint64_t max_encap_depth = 1;
  std::string security_log;
  std::string cp_ranges_file;
  std::vector<std::string> cp_ranges;
};

/// Wait until `deadline_ns` with sub-millisecond accuracy. sleep_for alone has
/// millisecond granularity on most platforms, which turns a paced replay into a
/// burst generator and makes the tail latency measure the pacer, not the
/// pipeline.
void wait_until(uint64_t deadline_ns) {
  for (;;) {
    const uint64_t now = gtpm::now_ns();
    if (now >= deadline_ns) return;
    const uint64_t remaining = deadline_ns - now;
    if (remaining > 500'000ULL) {
      std::this_thread::sleep_for(std::chrono::microseconds(200));
    } else {
      gtpm::cpu_relax();
    }
  }
}

void print_progress(const gtpm::PipelineSnapshot& s, double elapsed_s) {
  const double mpps = elapsed_s > 0 ? static_cast<double>(s.ingest.frames) / elapsed_s / 1e6 : 0.0;
  const double gbps =
      elapsed_s > 0 ? static_cast<double>(s.ingest.frames_bytes) * 8.0 / elapsed_s / 1e9 : 0.0;
  std::fprintf(stderr,
               "\r%8.1fs  %7.3f Mpps  %7.3f Gbps  metered=%llu  drops=%llu  unknown-teid=%llu  "
               "p99=%lluns   ",
               elapsed_s, mpps, gbps, static_cast<unsigned long long>(s.meter.events),
               static_cast<unsigned long long>(s.ingest.events_dropped),
               static_cast<unsigned long long>(s.meter.unknown_teid_events),
               static_cast<unsigned long long>(s.latency.p99_ns));
  std::fflush(stderr);
}

void print_summary(const gtpm::PipelineSnapshot& s, double elapsed_s, uint64_t records_written) {
  std::printf("\n");
  std::printf("=== gtp-meter summary ===\n");
  std::printf("  elapsed              %.3f s\n", elapsed_s);
  std::printf("  frames ingested      %llu (%.3f Mpps)\n",
              static_cast<unsigned long long>(s.ingest.frames),
              elapsed_s > 0 ? static_cast<double>(s.ingest.frames) / elapsed_s / 1e6 : 0.0);
  std::printf(
      "  bytes ingested       %llu (%.3f Gbps)\n",
      static_cast<unsigned long long>(s.ingest.frames_bytes),
      elapsed_s > 0 ? static_cast<double>(s.ingest.frames_bytes) * 8.0 / elapsed_s / 1e9 : 0.0);
  std::printf("  GTP-U G-PDUs         %llu\n",
              static_cast<unsigned long long>(s.ingest.gtpu_gpdus));
  std::printf("  GTP-U control        %llu\n",
              static_cast<unsigned long long>(s.ingest.gtpu_control));
  std::printf("  GTP-U parse errors   %llu\n",
              static_cast<unsigned long long>(s.ingest.gtpu_parse_errors));
  std::printf("  Diameter messages    %llu (errors %llu)\n",
              static_cast<unsigned long long>(s.ingest.diameter_messages),
              static_cast<unsigned long long>(s.ingest.diameter_parse_errors));
  std::printf("  not our traffic      %llu\n",
              static_cast<unsigned long long>(s.ingest.not_gtpu_port + s.ingest.non_ip));
  std::printf("  events dropped       %llu\n",
              static_cast<unsigned long long>(s.ingest.events_dropped));
  std::printf("  metered events       %llu\n", static_cast<unsigned long long>(s.meter.events));
  std::printf("  metered bytes        %llu (ul %llu / dl %llu)\n",
              static_cast<unsigned long long>(s.meter.bytes),
              static_cast<unsigned long long>(s.meter.ul_bytes),
              static_cast<unsigned long long>(s.meter.dl_bytes));
  std::printf("  unknown TEID         %llu events, %llu bytes\n",
              static_cast<unsigned long long>(s.meter.unknown_teid_events),
              static_cast<unsigned long long>(s.meter.unknown_teid_bytes));
  if (s.meter.teid_bind_failures != 0) {
    std::printf(
        "  TEID BIND FAILURES   %llu - the TEID table is too small for the session "
        "table; raise it or sessions go unmetered\n",
        static_cast<unsigned long long>(s.meter.teid_bind_failures));
  }
  std::printf("  flows                %llu active, %llu evictions\n",
              static_cast<unsigned long long>(s.meter.flows_active),
              static_cast<unsigned long long>(s.meter.flow_evictions));
  std::printf("  usage records        %llu emitted, %llu written, %llu dropped\n",
              static_cast<unsigned long long>(s.meter.records_emitted),
              static_cast<unsigned long long>(records_written),
              static_cast<unsigned long long>(s.meter.records_dropped));
  std::printf("  Gy events            %llu (%llu octets reported)\n",
              static_cast<unsigned long long>(s.meter.gy_events),
              static_cast<unsigned long long>(s.meter.gy_reported_octets));
  const unsigned long long sec_total =
      s.sec_nested_gtpu + s.sec_boundary_bridge + s.sec_source_spoof + s.sec_inspection_incomplete;
  if (sec_total != 0 || s.sec_inner_cp_proto != 0) {
    std::printf(
        "  SECURITY ALERTS      nested-gtpu=%llu depth-exceeded=%llu bridge=%llu "
        "cp-proto=%llu source-spoof=%llu incomplete=%llu enum=%llu\n",
        static_cast<unsigned long long>(s.sec_nested_gtpu),
        static_cast<unsigned long long>(s.sec_encap_depth_exceeded),
        static_cast<unsigned long long>(s.sec_boundary_bridge),
        static_cast<unsigned long long>(s.sec_inner_cp_proto),
        static_cast<unsigned long long>(s.sec_source_spoof),
        static_cast<unsigned long long>(s.sec_inspection_incomplete),
        static_cast<unsigned long long>(s.sec_enumeration_alerts));
  }
  std::printf("  TEID table           %llu / %llu entries, load %.3f, %.2f probes/lookup\n",
              static_cast<unsigned long long>(s.teid_table_size),
              static_cast<unsigned long long>(s.teid_table_capacity), s.teid_load_factor,
              s.teid_probes_per_lookup);
  if (s.latency.count > 0) {
    std::printf("  e2e latency (ns)     n=%llu p50=%llu p99=%llu p99.9=%llu p99.99=%llu max=%llu\n",
                static_cast<unsigned long long>(s.latency.count),
                static_cast<unsigned long long>(s.latency.p50_ns),
                static_cast<unsigned long long>(s.latency.p99_ns),
                static_cast<unsigned long long>(s.latency.p999_ns),
                static_cast<unsigned long long>(s.latency.p9999_ns),
                static_cast<unsigned long long>(s.latency.max_ns));
  }
}

}  // namespace

int main(int argc, char** argv) {
  Options opt;

  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    auto next = [&](const char* name) -> const char* {
      if (i + 1 >= argc) {
        std::fprintf(stderr, "gtp-meter: %s needs a value\n", name);
        std::exit(2);
      }
      return argv[++i];
    };

    if (arg == "-h" || arg == "--help") {
      usage();
      return 0;
    } else if (arg == "--pcap") {
      opt.pcap_path = next("--pcap");
    } else if (arg == "--interface") {
      opt.interface = next("--interface");
    } else if (arg == "--sessions") {
      opt.sessions_path = next("--sessions");
    } else if (arg == "--records") {
      opt.records_path = next("--records");
    } else if (arg == "--http") {
      if (!parse_ranged_arg("--http", next("--http"), 0, 65535, opt.http_port)) return 2;
    } else if (arg == "--http-bind") {
      opt.http_bind = next("--http-bind");
    } else if (arg == "--loops") {
      if (!parse_ranged_arg("--loops", next("--loops"), 0, UINT32_MAX, opt.loops)) return 2;
    } else if (arg == "--max-pps") {
      if (!parse_u64_arg(next("--max-pps"), opt.max_pps)) return 2;
    } else if (arg == "--report-interval") {
      if (!parse_ranged_arg("--report-interval", next("--report-interval"), 0,
                            UINT64_MAX / 1'000'000'000ULL, opt.report_interval_s)) {
        return 2;
      }
    } else if (arg == "--volume-threshold") {
      if (!parse_ranged_arg("--volume-threshold", next("--volume-threshold"), 0, UINT64_MAX >> 20,
                            opt.volume_threshold_mb)) {
        return 2;
      }
    } else if (arg == "--ring-size") {
      if (!parse_u64_arg(next("--ring-size"), opt.ring_size)) return 2;
    } else if (arg == "--latency-sample") {
      if (!parse_ranged_arg("--latency-sample", next("--latency-sample"), 0, UINT32_MAX,
                            opt.latency_sample)) {
        return 2;
      }
    } else if (arg == "--ingest-cpu") {
      opt.ingest_cpu = std::atoi(next("--ingest-cpu"));
    } else if (arg == "--meter-cpu") {
      opt.meter_cpu = std::atoi(next("--meter-cpu"));
    } else if (arg == "--reporter-cpu") {
      opt.reporter_cpu = std::atoi(next("--reporter-cpu"));
    } else if (arg == "--learn-teids") {
      opt.learn_teids = true;
    } else if (arg == "--no-flows") {
      opt.track_flows = false;
    } else if (arg == "--no-latency") {
      opt.measure_latency = false;
    } else if (arg == "--busy-poll") {
      opt.busy_poll = true;
    } else if (arg == "--security") {
      opt.security = true;
    } else if (arg == "--max-encap-depth") {
      if (!parse_ranged_arg("--max-encap-depth", next("--max-encap-depth"), 0, UINT8_MAX,
                            opt.max_encap_depth)) {
        return 2;
      }
    } else if (arg == "--cp-range") {
      opt.cp_ranges.emplace_back(next("--cp-range"));
    } else if (arg == "--cp-ranges") {
      opt.cp_ranges_file = next("--cp-ranges");
    } else if (arg == "--security-log") {
      opt.security_log = next("--security-log");
    } else if (arg == "--quiet") {
      opt.quiet = true;
    } else {
      std::fprintf(stderr, "gtp-meter: unknown option %s (try --help)\n", arg.c_str());
      return 2;
    }
  }

  if (opt.pcap_path.empty() == opt.interface.empty()) {
    std::fprintf(stderr, "gtp-meter: give exactly one of --pcap or --interface\n");
    usage();
    return 2;
  }

  std::signal(SIGINT, on_signal);
  std::signal(SIGTERM, on_signal);

  // --- source -------------------------------------------------------------
  std::unique_ptr<gtpm::PacketSource> source;
  std::string error;
  if (!opt.pcap_path.empty()) {
    gtpm::PcapReplaySource::Options popt;
    popt.loops = static_cast<uint32_t>(opt.loops);
    auto replay = gtpm::PcapReplaySource::open(opt.pcap_path, popt, error);
    if (replay == nullptr) {
      std::fprintf(stderr, "gtp-meter: %s\n", error.c_str());
      return 1;
    }
    std::fprintf(stderr, "gtp-meter: loaded %zu packets (%zu bytes, link type %u) from %s\n",
                 replay->file().packets().size(), replay->file().total_bytes(), replay->link_type(),
                 opt.pcap_path.c_str());
    source = std::move(replay);
  } else {
    gtpm::LiveCaptureSource::Options lopt;
    lopt.interface = opt.interface;
    auto live = gtpm::LiveCaptureSource::open(lopt, error);
    if (live == nullptr) {
      std::fprintf(stderr, "gtp-meter: %s\n", error.c_str());
      return 1;
    }
    std::fprintf(stderr, "gtp-meter: capturing on %s\n", opt.interface.c_str());
    source = std::move(live);
  }

  // --- runtime ------------------------------------------------------------
  gtpm::RuntimeConfig cfg;
  cfg.meter.report_interval_ns = opt.report_interval_s * 1'000'000'000ULL;
  cfg.meter.volume_threshold_bytes = opt.volume_threshold_mb << 20;
  cfg.meter.learn_unknown_teids = opt.learn_teids;
  cfg.meter.track_flows = opt.track_flows;
  cfg.meter_ring_size = opt.ring_size;
  cfg.records_path = opt.records_path;
  cfg.ingest_cpu = opt.ingest_cpu;
  cfg.meter_cpu = opt.meter_cpu;
  cfg.reporter_cpu = opt.reporter_cpu;
  cfg.measure_latency = opt.measure_latency;
  cfg.busy_poll = opt.busy_poll;

  if (opt.security) {
    gtpm::SecurityConfig sc;
    sc.enabled = true;
    sc.max_encap_depth = static_cast<uint8_t>(opt.max_encap_depth == 0 ? 1 : opt.max_encap_depth);
    if (!opt.cp_ranges_file.empty()) {
      const gtpm::CpLoadResult r = gtpm::load_cp_addresses(opt.cp_ranges_file, sc.cp_addrs);
      if (!r.ok()) {
        std::fprintf(stderr, "gtp-meter: %s\n", r.error.c_str());
        return 1;
      }
      std::fprintf(stderr, "gtp-meter: loaded %zu control-plane ranges (%zu skipped)\n", r.added,
                   r.skipped);
    }
    for (const std::string& cidr : opt.cp_ranges) {
      if (!gtpm::parse_cidr_into(cidr, sc.cp_addrs)) {
        std::fprintf(stderr, "gtp-meter: bad --cp-range %s\n", cidr.c_str());
        return 1;
      }
    }
    // The ingest thread and the metering engine share the same policy; each
    // runs the checks it is positioned to run.
    cfg.ingest.security = sc;
    cfg.meter.security = sc;
    cfg.security_path = opt.security_log;
    std::fprintf(stderr,
                 "gtp-meter: tunnel-abuse detection ON (max-encap-depth %u, %u v4 + %u v6 "
                 "control-plane ranges)\n",
                 sc.max_encap_depth, sc.cp_addrs.v4_count, sc.cp_addrs.v6_count);
  }
  cfg.latency_sample_every =
      static_cast<uint32_t>(opt.latency_sample == 0 ? 1 : opt.latency_sample);

  gtpm::Runtime runtime(cfg);

  if (!opt.sessions_path.empty()) {
    const gtpm::SessionLoadResult sessions = gtpm::load_sessions_csv(opt.sessions_path);
    if (!sessions.ok()) {
      std::fprintf(stderr, "gtp-meter: %s\n", sessions.error.c_str());
      return 1;
    }
    const size_t installed = runtime.install_sessions(sessions.sessions);
    std::fprintf(stderr, "gtp-meter: installed %zu sessions (%zu malformed rows skipped)\n",
                 installed, sessions.skipped_lines);
  } else if (!opt.learn_teids) {
    std::fprintf(stderr,
                 "gtp-meter: no --sessions given; every TEID will count as unknown. "
                 "Pass --learn-teids to meter them anyway.\n");
  }

  runtime.start();

  std::unique_ptr<gtpm::HttpReporter> http;
  if (opt.http_port != 0) {
    http = std::make_unique<gtpm::HttpReporter>(runtime, static_cast<uint16_t>(opt.http_port),
                                                opt.http_bind);
    if (!http->start(error)) {
      std::fprintf(stderr, "gtp-meter: %s\n", error.c_str());
      runtime.stop();
      return 1;
    }
    std::fprintf(stderr, "gtp-meter: metrics on http://%s:%u/metrics\n", opt.http_bind.c_str(),
                 http->port());
  }

  // --- ingest loop (this thread) ------------------------------------------
  // A paced replay uses a smaller batch: 256 packets released at once is a
  // burst, and a burst measures queueing, not the pipeline.
  const size_t batch_size = opt.max_pps != 0 ? 32 : 256;
  std::vector<gtpm::PcapPacket> batch(batch_size);
  const uint64_t started = gtpm::now_ns();
  uint64_t last_progress = started;
  uint64_t pacing_budget_start = started;
  uint64_t pacing_packets = 0;

  while (!g_stop.load(std::memory_order_acquire)) {
    const size_t n = source->next_batch(batch.data(), batch.size());
    if (n == 0) {
      if (source->exhausted()) break;
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
      continue;
    }

    for (size_t i = 0; i < n; ++i) {
      const gtpm::LinkLayer link = gtpm::strip_link_layer(source->link_type(), batch[i].data);
      if (!link.valid) continue;
      // Live capture timestamps come from the kernel; replay restamps with the
      // local clock so end-to-end latency measures this pipeline, not the age
      // of the capture file.
      const uint64_t ts = opt.pcap_path.empty() ? batch[i].ts_ns : gtpm::now_ns();
      if (link.is_ethernet) {
        (void)runtime.ingest().process_frame(link.payload, ts);
      } else {
        (void)runtime.ingest().process_ip(link.payload, ts,
                                          static_cast<uint16_t>(link.payload.size()));
      }
    }

    if (opt.max_pps != 0) {
      pacing_packets += n;
      wait_until(pacing_budget_start + pacing_packets * 1'000'000'000ULL / opt.max_pps);
      if (gtpm::now_ns() - pacing_budget_start > 1'000'000'000ULL) {
        pacing_budget_start = gtpm::now_ns();
        pacing_packets = 0;
      }
    }

    const uint64_t now = gtpm::now_ns();
    if (!opt.quiet && now - last_progress > 500'000'000ULL) {
      last_progress = now;
      print_progress(runtime.snapshot(), static_cast<double>(now - started) / 1e9);
    }
  }

  // Let the metering thread catch up on whatever is still in flight before we
  // read the final numbers.
  const uint64_t drain_deadline = gtpm::now_ns() + 2'000'000'000ULL;
  while (!runtime.meter_ring().empty_approx() && gtpm::now_ns() < drain_deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }

  const double elapsed_s = static_cast<double>(gtpm::now_ns() - started) / 1e9;
  runtime.stop();
  if (http != nullptr) http->stop();

  print_summary(runtime.snapshot(), elapsed_s, runtime.records_written());
  return 0;
}
