# Tunnel-abuse detection

An optional detection layer for the attacks in Shaik, Jaschek & Seifert,
*Uncovering hidden paths in 5G core: Exploiting protocol tunneling and network
boundary bridging* (ACM CCS '25). It is **off by default**; enable it with
`--security`.

## What it is, and what it is not

This pipeline is a **passive tap**. It never transmits a packet, so it does not
and cannot implement the TS 29.281 §7.3 error-indication *response* — which is
just as well, because §6.2.3 of the paper shows the error indication is itself
an enumeration oracle when it is unthrottled, and that silent-drop alone does
not stop enumeration either. What a monitor can do is **classify the same
conditions §7.3 describes and raise an alert**, and for the source-binding check
also refuse to mis-attribute the bytes.

It is deliberately **not an IDS**. It surfaces anomalies it is already
positioned to see from parsing headers, and it says loudly when it could not
look. Every check reads packet **headers only** and carries verdict bits, never
payload — which keeps it on the compliant side of the privacy/regulatory line
the paper draws around user-plane content inspection (§8.1, §9).

## The four detections

| # | Attack (paper) | Signal | Where it runs |
|---|---|---|---|
| 1 | Protocol tunneling, A1/A2 substrate | inner payload is itself GTP-U | ingest thread |
| 2 | Charging-fraud reflection (A2) | inner source IP ≠ the TEID's bound UE IP | metering thread |
| 3 | Network boundary bridging (NBB) | inner control protocol **and** inner control-plane destination | ingest thread |
| 4 | TEID enumeration (T1) | one source probing many distinct TEIDs | reporter thread |

Plus a fifth that underpins the rest: **inspection-incomplete**. When the parser
gives up — an IPv6 extension-header chain past its cap, a non-initial fragment —
it sets a flag rather than silently passing the packet. A detector that can be
steered into a silent blind spot is worse than none, because the absence of
alerts reads as an absence of attacks.

### 1 — Nested GTP-U (the linchpin)

On N3 a G-PDU whose inner payload is itself GTP-U has no legitimate cause, so
this is a high-precision signal. The parser peels nested layers up to a hard
structural cap (`kMaxInspectDepth = 8`, independent of config) and classifies
the **innermost** packet — which is what the boundary-bridging and reflection
primitives actually target. `--max-encap-depth N` (default 1) sets the alert
threshold; the paper's recommended UPF mitigation is exactly "reject beyond a
single encapsulation layer."

This one check catches the substrate of A1 and A2 both, because both bypass the
outer TEID-IP check specifically by nesting.

### 2 — Source binding (a metering-integrity guarantee)

A UE may only source packets from its own inner IP. A packet on the victim's
uplink TEID sourced from another address is the reflection primitive (A2): its
whole purpose is to make the meter bill the victim for traffic they did not
send. When the session's `ue_ipv4` is known, such a packet is **alerted and not
billed** — this is a correctness guarantee, not only a security one. Downlink is
not checked (the inner source there is the remote peer, not the UE).

Populate it with a seventh CSV column:
`imsi,ul_teid,dl_teid,rating_group,msisdn,apn,ue_ipv4`.

### 3 — Boundary bridging (the conjunction)

Two bits: the inner payload is a control protocol (NGAP over SCTP:38412, PFCP
over UDP:8805, GTP-C over UDP:2123), and its destination is inside a configured
control-plane range (`--cp-range CIDR`, repeatable, or `--cp-ranges FILE`).
Either bit alone is noisy; the **conjunction** (`gtpm_security_boundary_bridge_total`)
is the low-false-positive NBB signature.

### 4 — TEID enumeration

The reporter thread correlates unknown-TEID and nested-GTP-U alerts per source
over a sliding window and fires **once per source per window** when a source
crosses a distinct-TEID threshold. The T1 signature — incrementing inner TEIDs,
since most cores allocate sequentially from 1 and use only the low 16 bits — is
reported in the alert (`"sequential":true`).

## Cost on the metering fast path

Detection off is **one predictable branch** per GTP-U packet; the default build
path is unchanged. With it on, a benign packet pays the classifier
(~7–14 cycles, all on lines already loaded by the parser) and the metering
thread pays two compares for the source check. Verified byte-for-byte: a benign
run meters identical totals with detection on and off. The expensive part —
nested re-inspection — is paid only by packets that are actually nested, of
which conformant traffic has none.

The heavy correlation (enumeration) is on the reporter thread, off the packet
path entirely, over a fixed-size table that never allocates while draining.

## Where the alerts go

Alerts cross two SPSC rings (one per producer thread — ingest and metering) to
the reporter, which writes NDJSON to `--security-log FILE` and exposes
Prometheus counters (`gtpm_security_*` on `/metrics`) plus a summary line at
shutdown. Like every other queue here the alert rings **drop and count** under
overload (`gtpm_security_alerts_dropped_total`) so detection never back-pressures
metering.

## Running it

```bash
gtp-meter --pcap capture.pcap --sessions sessions.csv \
    --security \
    --cp-ranges config/control-plane-ranges.example.txt \
    --security-log alerts.ndjson \
    --http 9109
```

## Validation

`tests/test_security.cpp` builds each attack shape offline (nested GTP-U,
spoofed inner source, inner NGAP/PFCP to a control-plane range, a deep IPv6
extension chain) and replays it through the real ingest path and metering
engine, asserting the right bit fires and — for benign traffic — that nothing
does and the metered totals are unchanged. The fixtures construct no live
traffic and drive nothing but this repo's own parser. The suite passes clean
under ASan+UBSan; the two-producer alert rings pass under ThreadSanitizer.

## Scope and honesty

- The detectors were validated against **reconstructed** attack shapes built
  from the paper's descriptions, not against capture files from the disclosed
  PoCs. Validating against the actual PoC traffic — replayed through the same
  offline expected-verdict harness — is the step that turns "should catch it"
  into "does catch it."
- SEID/PFCP enumeration (T2) lives on N4 and only reaches this N3 tap when PFCP
  appears as an inner payload, which detection 3 already surfaces. An N3 monitor
  cannot see the N4 control channel directly, and this layer does not claim to.
- `--learn-teids` (a replay convenience) turns every unknown TEID into a
  legitimate session and so destroys the enumeration signal. Do not combine it
  with `--security`.
