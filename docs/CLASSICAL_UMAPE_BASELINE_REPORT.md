# Classical UMAPE Implementation: Experimental Baseline

## 1. Purpose

This report records the implementation validation and performance
measurements for the classical UMAPE authentication protocol.

The results provide a reference for evaluating the proposed
mobility-aware authentication-handover extension.

## 2. Software Validation

- Automated test cases: 89
- Passed: 89
- Failed: 0
- Corrected ECC implementation: merged through PR #22
- Python environment: Python 3.14.8

These tests establish functional regression coverage, not formal
cryptographic security proofs.

## 3. Python Authentication Baseline

Number of independent experiments: 100

| Metric | Result |
|---|---:|
| Successful authentication | 100/100 |
| Session-key agreement | 100/100 |
| Mean cryptographic computation | 3.125249 ms |
| Median | 2.998775 ms |
| Standard deviation | 0.373752 ms |
| Minimum | 2.771407 ms |
| Maximum | 4.461524 ms |

Dataset:
- ns3_integration/results/umape_baseline_compact_sizes.csv
- ns3_integration/results/umape_baseline_compact_sizes.json

## 4. Authentication Message Sizes

The compact serializer includes the authentication fields and an
8-byte timestamp in each message.

| Message | Size |
|---|---:|
| M1 | 105 bytes |
| M2 | 138 bytes |
| M3 | 106 bytes |
| M4 | 106 bytes |
| Total | 455 bytes |

These values represent serialized application payloads. They exclude
UDP, IP and Wi-Fi headers.

## 5. ECC Primitive Benchmark

Configuration:
- Curve: NIST P-256 / secp256r1
- Hash: SHA-256
- Independent runs: 5
- Iterations per operation per run: 1,000
- Warm-up iterations: 50

| Operation | Average mean time | Across-run SD |
|---|---:|---:|
| Base-point scalar multiplication | 0.036370 ms | 0.003026 ms |
| Arbitrary-point scalar multiplication | 0.367686 ms | 0.012234 ms |
| ECC point addition | 0.036596 ms | 0.003995 ms |
| SHA-256 | 0.000718 ms | 0.000061 ms |

Arbitrary-point multiplication includes project conversion overhead.
These values measure complete project methods rather than isolated
cryptographic library internals.

Dataset:
- ns3_integration/results/primitive_benchmark_summary_corrected.csv
- ns3_integration/results/primitive_benchmark_summary_corrected.json
- ns3_integration/results/primitive_runs_corrected/

## 6. NS-3 Network Experiments

The network-coupled implementation transports UMAPE M1-M4 messages
through an NS-3 simulated wireless network and invokes Python protocol
operations through a worker process.

Repeated network experiment:
- Independent runs: 30
- Messages transmitted: 120
- Messages received: 120
- Payload matches: 120
- Packet delivery ratio: 100%
- Payload integrity: 100%
- Mean message delay: 6.999833 ms
- Standard deviation of message delay: 3.132878 ms
- Mean run-average delay: 6.999833 ms
- Across-run SD of average delay: 1.720097 ms

These results establish message transport and payload integrity.
They should not be interpreted as 30 complete cryptographic
authentication sessions.

## 7. Distance and Receiver Sensitivity

The tested topology uses Vehicle, UAV and RSU nodes in a static
linear arrangement.

At the original receiver setting of -86 dBm:
- Successful authentication was observed at 68 m in 5/5 runs.
- Successful authentication was observed at 69 m in 5/5 runs.
- At 70 m, authentication failed in 5/5 runs.
- A subsequent diagnostic rerun at 60 m succeeded: all four messages
  were received, and authentication and session-key agreement completed.
  This was a single diagnostic run, not a five-run reliability measurement.

At the experimental receiver setting of -87 dBm:
- Authentication succeeded at 70 m in 5/5 runs.
- All four messages were received in each run.
- Session-key agreement succeeded in each run.
- No PHY preamble detection failures were recorded.

The -87 dBm experiment is a separate PHY sensitivity analysis.
The original -86 dBm setting remains the classical baseline.

The results characterize this simulated configuration and do not
establish real-world UAV communication range.

## 8. Experimental Limitations

1. The network integration is a hybrid Python/NS-3 co-simulation.
   It is not a fully distributed deployment.
2. The current topology is static and does not yet model UAV
   mobility or authentication handover.
3. The repeated NS-3 delivery experiments measure transport and
   payload integrity, not a complete authentication session in
   every repetition.
4. The distance and receiver-sensitivity results apply to the
   configured propagation and PHY models.
5. Functional tests and benchmarks do not constitute formal
   cryptographic security proofs.
6. Network throughput values from different experiment scripts
   should not be compared until their measurement windows and
   calculation methods are standardized.

## 9. Research Baseline

The classical UMAPE implementation and its initial performance
characterization provide the reference for the next research phase:

Mobility-Aware Authentication Handover for UMAPE.

The extension will be evaluated separately against this baseline
using authentication latency, handover latency, message overhead,
session-key continuity, packet delivery and mobility scenarios.
