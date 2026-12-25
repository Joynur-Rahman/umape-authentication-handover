# Route-Aware Handover: 130 m Experiment

## Configuration
- Simulation time: 50 seconds
- Maximum communication range: 70 m
- Vehicle starting position: 20 m
- UAV-2 position: 130 m
- Vehicle speed: 5 m/s
- Topology: Five nodes (Vehicle, UAV-1, RSU-1, UAV-2, RSU-2)

## Handover
- Trigger time: 28.5 seconds
- Vehicle-to-UAV-1 distance: 72.5 m
- Vehicle-to-UAV-2 distance: 57.5 m
- Vehicle-to-UAV-2 route: Ready
- UAV-2-to-Vehicle route: Ready

## Results

| Metric | Session 1 | Session 2 |
|---|---:|---:|
| Authentication | SUCCESS | SUCCESS |
| Messages received | 4/4 | 4/4 |
| PDR | 100% | 100% |
| Average network delay | 6.88915 ms | 9.19534 ms |
| Authentication latency | 31.6547 ms | 40.2959 ms |
| Cryptographic processing | 4.09813 ms | 3.51453 ms |
| Python worker RTT | 8.30418 ms | 5.73531 ms |
| Total received bytes | 455 | 455 |
| Session key verified | YES | YES |

## Conclusion
The route-aware handover successfully completed the full UMAPE
M1-M4 authentication with UAV-2 at the tested 130 m configuration.

This is one successful run. Repeated runs are still required
before drawing reliability or performance conclusions.

## Files
- distance_route_aware_130m_run1.csv
- distance_route_aware_130m_run1.log
- distance_route_aware_130m_run1_notes.md
