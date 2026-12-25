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

## 7. Static Distance and Receiver-Sensitivity Characterization

The earlier distance experiment used a static linear topology with
Vehicle, UAV and RSU nodes. It is separate from the mobile two-UAV
experiment documented in Section 8.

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

These results characterize the configured propagation and PHY models.
They do not establish real-world UAV communication range.

## 8. Two-UAV Mobility: Distance-Triggered Full Re-authentication (Stage 7)

### 8.1 Experimental objective and protocol scope

Stage 7 extends the classical UMAPE implementation with a mobile
five-node NS-3 scenario:

- Vehicle
- UAV-1 and RSU-1
- UAV-2 and RSU-2

The original UMAPE M1-M4 authentication message flow was retained.
A distance-based coordinator rule selects when to initiate a second
full UMAPE authentication with UAV-2. The distance-selection rule is
an experimental mobility extension; it is not a handover mechanism
specified by the original UMAPE paper.

This experiment therefore evaluates:

**Original UMAPE authentication + distance-triggered UAV selection +
full re-authentication with the target UAV.**

It does not yet evaluate the proposed optimized or PQC-assisted
authentication-handover protocol.

### 8.2 Mobility and trigger configuration

- Vehicle initial position: x = 20 m
- UAV-1 position: x = 0 m
- UAV-2 position: x = 120 m
- Vehicle speed: 5 m/s
- Vehicle movement starts at simulation time: 18.0 s
- UAV-2 eligibility bound in the coordinator rule: 70 m
- Target-selection margin: UAV-2 must be at least 10 m closer than UAV-1
- Trigger condition: distance(vehicle, UAV-2) <= 70 m and
  distance(vehicle, UAV-2) + 10 m < distance(vehicle, UAV-1)

The 70 m value is a configured simulation eligibility threshold for
this experiment. It should not be interpreted as a measured or
guaranteed real-world communication range.

### 8.3 Observed mobility trigger

The trigger occurred once at simulation time 27.25 s:

| Measurement | Value |
|---|---:|
| Vehicle-to-UAV-1 distance | 66.25 m |
| Vehicle-to-UAV-2 distance | 53.75 m |
| UAV-2 distance advantage | 12.50 m |
| Trigger condition | Satisfied |

The coordinator then started Session 2 using the existing UAV-2
authentication path.

### 8.4 Stage 7 authentication results

This is one successful simulation run. Each session carries four
authentication messages; the 100% PDR below is 4/4 messages for that
session, not a multi-run reliability estimate.

| Metric | Session 1 (UAV-1) | Session 2 (UAV-2) |
|---|---:|---:|
| Authentication status | SUCCESS | SUCCESS |
| Messages transmitted | 4 | 4 |
| Messages received | 4 | 4 |
| Authentication-message PDR | 100% | 100% |
| Received authentication payload | 455 bytes | 455 bytes |
| Average network delay | 6.88915 ms | 9.20532 ms |
| Cryptographic processing | 4.73464 ms | 4.45305 ms |
| Python worker round-trip | 7.28350 ms | 7.16165 ms |
| End-to-end authentication latency | 32.2912 ms | 41.2743 ms |
| Session-key verification | YES | YES |

Per-message network delays:

| Message | Session 1 | Session 2 |
|---|---:|---:|
| M1 | 3.6762 ms | 12.6565 ms |
| M2 | 10.7201 ms | 7.7801 ms |
| M3 | 4.0501 ms | 6.2701 ms |
| M4 | 9.1102 ms | 10.1145 ms |

The run confirms that both full authentication sessions completed
successfully in the simulated mobile topology, with session-key
verification reported for both. The higher Session 2 latency is an
observation from this run only; repeated controlled experiments are
required before attributing the difference to distance or mobility.

The program also reports 0.117565 Mbps for Session 1 and 0.0909313 Mbps
for Session 2. These values are derived from received authentication
payload bytes over the authentication measurement interval. They are
not user-plane application throughput measurements because a separate
continuous service-data flow has not yet been added.

Run output:
- ns3_integration/results/umape_two_uav_mobility_stage7_handover.csv

### 8.5 Interpretation

Stage 7 demonstrates a working distance-triggered change from the
UAV-1 authentication path to the UAV-2 authentication path. The
coordinator initiates a complete M1-M4 UMAPE re-authentication with
the target UAV after the distance rule is met.

This is an application-level serving-UAV selection and
re-authentication experiment over the simulated ad hoc network. It
does not represent Wi-Fi access-point reassociation, nor does it yet
measure application-service interruption or continuity.

## 9. Experimental Limitations and Remaining Work

1. The network integration is a hybrid Python/NS-3 co-simulation,
   not a fully distributed deployment.
2. Stage 7 currently has one reported mobility run and one trigger
   point. Repeated runs with controlled seeds are needed for robust
   latency, PDR and success-rate estimates.
3. A systematic mobile distance sweep across multiple UAV separations,
   vehicle speeds and trigger thresholds has not yet been completed.
4. The 70 m condition is an experiment configuration parameter,
   not a real-world UAV coverage claim.
5. The current PDR values refer to the four authentication messages
   in each session. There is no separate continuous user-data flow.
6. Application-service continuity, packet loss during a serving-UAV
   change, and handover interruption time have not yet been measured.
7. The reported payload-throughput values describe authentication
   payload over the authentication interval, not user-plane throughput.
8. Both Stage 7 sessions use the complete original UMAPE M1-M4 flow.
   The optimized authentication-handover protocol and its PQC variant
   have not yet been implemented or evaluated in this experiment.
9. Functional tests and benchmarks do not constitute formal
   cryptographic security proofs.
10. Static receiver-sensitivity results in Section 7 and mobile
    distance-trigger results in Section 8 are different experiments
    and should not be merged into a single range claim.

## 10. Research Baseline and Next Steps

The classical reference now includes:

1. Python-only authentication and cryptographic benchmarks.
2. Static NS-3 message-transport and receiver-sensitivity experiments.
3. A two-UAV mobile scenario in which distance triggers full classical
   UMAPE re-authentication with the target UAV.

The next evaluation steps are:

1. Run controlled repetitions of the two-UAV mobility experiment.
2. Sweep UAV separation, vehicle speed and distance-trigger settings.
3. Add continuous service traffic and measure packet delivery and
   handover interruption around the serving-UAV change.
4. Implement the proposed authentication-handover extension.
5. Compare full UMAPE re-authentication and the proposed extension
   under identical topology, mobility, traffic and seed conditions,
   including authentication latency, computation, message overhead,
   PDR and service interruption.

The mobile classical experiment is a baseline for that comparison,
not evidence that the optimized handover protocol is already complete.
