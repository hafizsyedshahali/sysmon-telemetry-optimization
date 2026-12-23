# Diagrams

| # | Figure | Type | Source |
|---|---|---|---|
| 1 | SOC lab architecture | Mermaid (renders on GitHub) | [README.md → Architecture](../README.md#architecture) |
| 2 | Windows-to-Wazuh telemetry pipeline and reconciliation flow | Mermaid | [README.md → Architecture](../README.md#architecture) |
| 3 | Original vs optimized agent buffer | SVG | [buffer-capacity.svg](buffer-capacity.svg) |
| 4 | Three-level stress-test reconciliation | SVG | [stress-test-reconciliation.svg](stress-test-reconciliation.svg) |
| 5 | Delivery timeline (all levels; Level 3 delayed delivery) | SVG | [delivery-timeline.svg](delivery-timeline.svg) |
| 6 | Operational EPS benchmark comparison | SVG | [eps-benchmarks.svg](eps-benchmarks.svg) |
| 7 | Security telemetry validation matrix | SVG | [validation-matrix.svg](validation-matrix.svg) |

Regenerate every SVG from the files in `evidence/` (standard-library Python, no dependencies):

```bash
python3 diagrams/src/make_charts.py
```

All plotted values are read from evidence files at generation time. Nothing is simulated, and no dashboard screenshots are included. The charts carry their own caveats: the benchmark windows are observational, and zero loss applies to the test events only.

Colours: categorical slots `#257de0`, `#f47230` and `#00b894`, validated for colour-vision-deficiency separation. Every series is also labelled directly, so colour is never the only cue.
