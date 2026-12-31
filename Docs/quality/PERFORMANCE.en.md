# Flow performance

[Русский](PERFORMANCE.md) · [Interactive report](../reports/2.7.2-58/index.html#en-performance) · [Repeat the measurements](TESTING.en.md#measure)

Local builds: macOS 2.7.2 (58) and Linux 0.1.0-2. The host was an Apple M4 Pro with 24 GiB, 14 logical CPUs and macOS 27.3.1 (26C91). Rosetta ran the x86_64 Mac code. Linux ARM64 processes ran in Colima on an aarch64 `6.8.0-117-generic` kernel. QEMU ran the x86_64 binaries. No physical Intel Mac or Linux results are available. Loopback rates cannot predict throughput to a VPN provider.

**Main run:** 54 completed jobs in 55 attempts. One baseline Linux TCP job required a retry. The builds met 108 of 144 targets: 12 of 12 on Mac, 49 of 66 on Linux ARM64 and 47 of 66 on Linux under QEMU. Mac server selection and first history reads were faster. A single stream with a strict quota slowed down. The Linux candidate received every UDP reply on time but missed the targets for added UDP latency and the CPU cost of TCP monitoring.

Of 626 comparisons with earlier versions, 301 improved, 279 worsened, 25 were unchanged and 21 differed only by rounding. Mac results worsened in 80 of 170 pairs and Linux results in 199 of 456. Against the same standalone sing-box, Flow performed worse in 157 of 200 comparisons, better in 42 and equally in one. Comparisons cover different modes, metrics and workloads. They cannot establish how many users would notice a difference.

## Reading the results

| Data | Interpretation |
|---|---|
| [Run configuration and versions](../reports/2.7.2-58/report.json) | `collection.run` identifies the run and the measured sources. `steps` lists successful jobs in order. `other_attempts` preserves failures. Job time includes preparation. |
| [JSON summary](../reports/2.7.2-58/performance.json) and [CSV](../reports/2.7.2-58/performance.csv) | Each row identifies the platform, architecture, version, case, unit, `n`, missing count, minimum, p50, p95, p99, maximum and raw JSON path. |
| [Individual observations](../reports/2.7.2-58/samples.csv) | `series` matches a summary row’s `id`. Blank values indicate missing data. Input files and the [reduction code](../../Scripts/reports/metrics.py) determine vector order. |
| [Comparisons](../reports/2.7.2-58/pairs.csv) and [targets](../reports/2.7.2-58/targets.csv) | `reference` and `series` identify baseline and current rows. `regression` reports direction, including small changes. `met` applies to one measured criterion. |
| [Additional trials](../reports/2.7.2-58/additional-performance.csv) and [observations](../reports/2.7.2-58/additional-samples.csv) | IDs start with `additional-`. The [reducer](../../Scripts/reports/supplement.py) keeps these trials separate from the main study. |
| [Earlier attempts](../reports/2.7.2-58/supporting/replication.json) | A different recorder produced ten Mac and eight Linux ARM64 results, two UDP aborts and two refusals to run a Swift test for the wrong architecture. These values stay outside the main sample. |
| [Interrupted run](../reports/2.7.2-58/supporting/interrupted.json) | 28 completed cases, two SOCKS5 failures and a retention assertion failure. Changes to the fixtures required a new run. No pooling across runs. |
| [Pre-fix run](../reports/2.7.2-58/supporting/before-series.json) | Two measurements of the new history query and three complete TCP jobs. An earlier ARM64 candidate interrupted one of four TCP jobs. See the [separate diagnostic records](../reports/2.7.2-58/supporting/peer-observations.json). |
| [Build before UDP owner changes](../reports/2.7.2-58/supporting/earlier-06.json) | The previous `flowd` had the same package revision and different SHA-256 hashes. The archive retains UDP timing windows, extended waits, gateway observations and descriptor load checks for both targets. |
| [Linux records](../reports/2.7.2-58/supporting/linux-scenarios.json) | Time to withdraw status after filter loss, TAP controls and network restoration. Repeats and [earlier `flowd` builds](../security/NETWORK-SAFETY.en.md) are separate. |

p50 is the median. For p95 and p99, use the values at one-based ranks `ceil(0.95 × n)` and `ceil(0.99 × n)` in the sorted sample. At `n = 1`, the report omits upper percentiles. p95 equals the maximum for `2 ≤ n < 20`. The same holds for p99 at `2 ≤ n < 100`. Thousands of responses from a few trials are not independent observations. No confidence intervals or significance tests were calculated.

The main summary has 3,802 metrics and 894,583 numeric observations. Of 5,883 blanks, 5,523 are baseline Linux UDP replies missing at cutoff under QEMU, 200 are unavailable Linux wakeups and 160 are Mac modes without window layout. Only Linux CPU seconds per GiB use a relative and absolute tolerance of `1e-12` for [direction comparisons](../../Scripts/reports/comparisons.py). Subtracting timestamps in seconds can yield slightly different values for identical tick counts. `pairs.csv` retains the raw delta and a `roundoff` flag. Threshold checks use unrounded values.

The Mac baseline used the 2.7.1 (56) source at `c5b567f2732f6de1ee439fc08d74ce998b92ab06` with the same measurement code. For the relay, `relay.py` changed while the test adapters and Python version stayed the same. Linux comparisons use the full 0.1.0-1 and 0.1.0-2 kits, which contain different engine versions. Within a version, `same-engine` compares the same sing-box executable alone and inside Flow. Targets come from the [earlier study](../Flow-Audit-2026-12-30/Flow-Audit.md#linux-perf). Results under emulation need confirmation on hardware.

Before the GTK and SQLite benchmarks ran, hashes for 69 source files matched between the builder and the checkout. Cargo rebuilt all four Release benchmarks. The report checks their [build hashes](../reports/2.7.2-58/supporting/linux-benchmarks.json) against the run records. The [clean application rebuild](REPRODUCIBLE-BUILDS.en.md) was a separate exercise. Recorded hashes and times help detect mixed runs but cannot authenticate the records on their own.

The [resource checks](../../Scripts/reports/metrics.py) reconcile Swift CPU usage with user and system time. In the Mac relay test, `relay` includes the generator, echo server and worker, while `worker` covers the worker process alone. Linux idle checks reconcile ticks and memory totals. UDP checks cover per-process CPU costs, PSS and received bytes. The one-way TCP test records only aggregate CPU seconds per GiB. This value can be checked against clock resolution, but the record lacks individual process readings.

The [image inventory](../reports/2.7.2-58/supporting/environments.json) lists selected system packages. Startup, idle and GTK tests used Ubuntu 26.04 with GTK 4.22.4 and libadwaita 1.9.1. TCP, UDP and SQLite used Ubuntu 24.04 with an ARM64 driver. For x86_64 execution this container also received target libraries from the build environment. See `test_runtime_sha256` in each JSON for their hashes.

Separately, Ubuntu 24.04 ARM64 under Colima ran [16 CI workflow commands](../reports/2.7.2-58/supporting/native-entry.json). Each fresh container installed the same DEB and verified hashes for the package, five programs, two benchmark tools and 14 scripts. The shell disconnected after 13 commands. The first UDP tail trial had no saved result. The resumed run rechecked its inputs. All 16 final records show exit code 0. Idle coverage remains partial because scheduler wakeups were unavailable. The results stay outside the main sample. The workflow did not run on GitHub Actions.

## Mac server selection

The [shared test](../../Tests/FlowMeterTests/TrafficPerformanceTests.swift) alternated the first and last server while disconnected. Selection time includes the encrypted write to a private temporary file. Each list size had three warm-ups and 101 measured selections. All times are in milliseconds.

| Execution | Servers | Selection p50, 2.7.1 → 2.7.2 | Selection p95, 2.7.2 | MainActor gap p95, 2.7.1 → 2.7.2 |
|---|---:|---:|---:|---:|
| ARM64 | 100 | 6.01 → 3.01 | 3.58 | 6.42 → 3.36 |
| ARM64 | 1,000 | 30.73 → 3.91 | 5.03 | 31.61 → 3.25 |
| ARM64 | 4,096 | 125.13 → 9.52 | 9.93 | 120.38 → 3.41 |
| Rosetta | 100 | 8.47 → 3.67 | 4.40 | 8.69 → 3.61 |
| Rosetta | 1,000 | 55.32 → 6.14 | 6.65 | 53.42 → 3.39 |
| Rosetta | 4,096 | 226.09 → 14.92 | 15.62 | 216.70 → 3.71 |

All 12 [selection and MainActor gap targets](../Flow-Audit-2026-12-30/Flow-Audit.md#large-list) were met: p95 below 50 and 16 ms respectively. The sampler requested a callback after 2 ms and included the beginning and end of selection. Scheduling affects this interval. The test did not time visible frame presentation.

Generating unique labels in isolation **took longer**. At 4,096 servers, median time rose from 56.80 to 70.84 ms on ARM64 and from 104.63 to 125.94 ms under Rosetta. Selection reuses unchanged labels. Across 31 repeats, median parsing time for the same links changed from 105.33 to 105.70 ms on ARM64 and from 225.04 to 230.14 ms under Rosetta. The search index in the comparison is experimental.

In the [earlier run](../reports/2.7.2-58/supporting/replication.json), median ARM64 selection took 130.42 → 8.53 ms. Parsing took 110.63 → 112.70 ms. The selection improvement recurred. Small changes in parsing time may reflect run conditions.

## Mac history and live activity

The [SQLite 3.54.0 fixture](../../Scripts/qa/HistoryLoad.swift) used 12 apps, 43,200 minutes and 518,400 rows. Each case included 101 pairs of reads. Timing covers `HistoryStore.report` with the OS page cache retained. Version 2.7.1 uses a regular connection and 2.7.2 uses a read-only connection. A repeat on the same connection can use a cached result. Each read included checks of totals, interval coverage and plot points outside the timed interval.

| Range | ARM64 first read p50, ms | Rosetta first read p50, ms | 2.7.2 first read p95, ARM64 / Rosetta, ms |
|---|---:|---:|---:|
| 15 min | 68.49 → 1.66 | 96.01 → 2.63 | 1.71 / 2.73 |
| 24 h | 70.56 → 2.81 | 98.51 → 4.36 | 2.89 / 4.47 |
| 7 days | 97.76 → 21.06 | 138.12 → 31.39 | 21.41 / 32.18 |
| 30 days | 247.55 → 113.19 | 342.28 → 160.74 | 117.11 / 164.23 |
| 30 days, one app | 117.09 → 36.24 | 163.69 → 54.79 | 36.68 / 55.35 |

Median repeat time for 30 days fell from 180.308 to 0.010 ms on ARM64 and from 249.862 to 0.016 ms under Rosetta. In the earlier ARM64 run, the first read took 233.41 → 109.90 ms. Cached timings cannot predict a new query or a changed database.

The [live activity test](../../Scripts/qa/measure-mac.md) supplied 100 synthetic processes, 12 with traffic, and one interface each second. Resource values are medians across four five-second windows. Update p95 covers 20 ticks. Memory includes Swift Testing and caches in the test process. `panel` enables publishing data for the panel. Now uses synchronous layout in a hidden 806 × 760 pt window. Both targets triggered the SwiftUI callback.

| 2.7.2 | State | CPU, % of one core | RSS / footprint, MiB | Interrupt wakeups/s | Update p95, ms |
|---|---|---:|---:|---:|---:|
| ARM64 | No window | 0.090 | 84.94 / 27.49 | 1.20 | 0.306 |
| ARM64 | Panel | 0.077 | 85.09 / 26.89 | 1.20 | 0.285 |
| ARM64 | Now | 1.44 | 135.01 / 185.72 | 11.67 | 13.68 |
| Rosetta | No window | 0.166 | 176.79 / 160.77 | 1.20 | 0.535 |
| Rosetta | Panel | 0.175 | 176.97 / 160.99 | 1.19 | 0.654 |
| Rosetta | Now | 2.29 | 212.59 / 299.60 | 11.85 | 18.45 |

The 2.7.1 ARM64 CPU medians were 0.081% with no window and 0.091% with panel updates. The first rose slightly and the second fell. Four short intervals cannot establish a lasting change. The Now tab did not exist in 2.7.1. On a real desktop, `nettop`, rendering and other processes add work.

## Mac TCP, UDP and quota costs

The [local echo test](../../Scripts/qa/measure-relay.py) allowed one outstanding request per stream. Each architecture ran 108 trials, three per combination. Each trial timed 384 requests of 1,024 B for TCP or 1,200 B for UDP. Separate throughput runs sent 8 MiB over TCP or 768 UDP datagrams of 1,200 B each. Rates are median one-way payload in MiB/s. The echo server and client shared one process. The relay or sing-box ran in a separate process. Live Redirector, channel encryption and system TUN were outside the test.

| Execution | Protocol / streams | Direct | sing-box | No quota, 2.7.1 → 2.7.2 | With quota, 2.7.1 → 2.7.2 |
|---|---|---:|---:|---:|---:|
| ARM64 | TCP / 1 | 892.32 | 523.05 | 349.17 → 336.15 | 152.62 → 35.96 |
| ARM64 | TCP / 8 | 2,031.02 | 1,224.36 | 965.64 → 959.51 | 198.76 → 173.20 |
| ARM64 | TCP / 64 | 1,557.42 | 1,431.77 | 692.60 → 683.28 | 196.15 → 317.00 |
| ARM64 | UDP / 1 | 19.51 | 11.00 | 8.53 → 8.49 | 6.55 → 2.06 |
| ARM64 | UDP / 8 | 54.00 | 48.93 | 42.14 → 40.91 | 12.22 → 4.96 |
| ARM64 | UDP / 64 | 67.74 | 54.38 | 43.65 → 42.95 | 12.65 → 20.76 |
| Rosetta | TCP / 1 | 729.17 | 433.22 | 291.16 → 285.67 | 131.93 → 33.07 |
| Rosetta | TCP / 8 | 1,397.90 | 782.04 | 732.16 → 719.05 | 161.46 → 144.43 |
| Rosetta | TCP / 64 | 1,000.97 | 872.41 | 677.64 → 669.41 | 158.94 → 233.34 |
| Rosetta | UDP / 1 | 17.00 | 9.71 | 7.67 → 7.76 | 5.80 → 1.98 |
| Rosetta | UDP / 8 | 41.19 | 38.31 | 27.80 → 28.95 | 9.92 → 4.49 |
| Rosetta | UDP / 64 | 49.97 | 42.42 | 30.37 → 30.94 | 10.22 → 16.08 |

**A single stream with a strict quota slowed down.** ARM64 TCP response p95 increased from 0.269 to 0.675 ms and relay CPU time rose from 4.01 to 22.18 s/GiB. With 64 streams, p95 fell from 6.258 to 3.514 ms and CPU time fell from 3.56 to 2.92 s/GiB. The earlier ARM64 trial also saw TCP throughput with quotas fall at one stream (141.89 → 33.53 MiB/s) and increase at 64 streams (191.95 → 278.45 MiB/s).

Write guarantees differ. The earlier usage database used WAL. After a reproducible loss of committed quota usage, the [candidate](../../Backend/relay.py) switched to a rollback journal and `synchronous=EXTRA`. A single stream waits for the commit before forwarding. Up to 16 concurrent debits can share a transaction. All 36 quota trials per architecture matched expected usage across both versions, including warm-up and both directions.

### Cost of one commit

A [control experiment](../../Scripts/qa/measure-debits.py) timed `Budget.charge` on fresh temporary SQLite 3.55.0 databases. The middle result changes only the journal and synchronization settings of the 2.7.1 code. Each combination ran nine times in rotating order. Each run included 16 warm-ups and 101 timed debits of 16,384 B. The fixture reopened each database and verified the total. No production database was opened.

| Execution | 2.7.1, WAL + FULL | 2.7.1, DELETE + EXTRA | 2.7.2, DELETE + EXTRA |
|---|---:|---:|---:|
| [ARM64](../reports/2.7.2-58/supporting/debits-arm64.json) | 0.0343 / 0.0430 | 0.1728 / 0.2405 | 0.1755 / 0.2634 |
| [Rosetta](../reports/2.7.2-58/supporting/debits-x86_64.json) | 0.0380 / 0.0488 | 0.1803 / 0.2471 | 0.1846 / 0.2680 |

Cells show p50 / p95 milliseconds over 909 observations. The change to SQLite settings on the older code reproduced most of the increase in per-debit time. This test excludes forwarding, concurrent requests and power failure. Returning to the earlier WAL design would restore dependence on the separate journal file.

### Process startup and energy

Medians over three starts with three-second idle intervals:

| Execution | Process | Ready, ms | CPU, % | RSS / footprint, MiB | Interrupt wakeups/s | OS estimate, mW |
|---|---|---:|---:|---:|---:|---:|
| ARM64 | Limit service | 202.41 | 0.024 | 38.28 / 27.52 | 2.00 | 0.030 |
| ARM64 | sing-box | 28.12 | 0.001 | 34.98 / 12.83 | 1.00 | 0.045 |
| Rosetta | Limit service | 283.55 | 0.043 | 54.22 / 44.92 | 2.00 | 0.021 |
| Rosetta | sing-box | 48.14 | 0.003 | 29.76 / 18.65 | 1.00 | 0.127 |

Readiness means the `ready` response before enabling capture for the service and the first TCP echo for sing-box. Full Mac app startup was not measured. Calibration of `libproc` against process CPU time gave 125/3 ns per tick on both targets, despite Rosetta’s virtual 1 ns tick. The `ri_energy_nj` estimate applies to a single process. It cannot predict battery life. The [Linux fixture](../reports/2.7.2-58/supporting/measurement-capabilities.json) exposed no readable `powercap` counters, battery data or scheduler wakeup statistics. The target of at most 0.2 W additional background power needs a [physical measurement](TESTING.en.md#power).

## Linux startup and idle costs

The [startup fixture](../../linux/integration/idle.py) uses a private D-Bus session and Xvfb with Cairo. Timing for `flowd` stops after an `offline` response over IPC. For the window and panel the endpoint is X11 `MapNotify`, followed by checks of visibility and PID. The service is already running for those GUI launches. The sample includes the first of 20 starts. Repeats in one run share a user directory. Input readiness and presentation on a physical monitor were outside this test.

| Execution | Process | Startup p50, ms, revision 1 → 2 | Startup p95, ms, revision 2 | Process PSS p50, MiB, revision 2 |
|---|---|---:|---:|---:|
| ARM64 | `flowd` | 1.65 → 1.59 | 1.72 | 10.35 |
| ARM64 | Panel | 86.97 → 83.66 | 85.02 | 136.21 |
| ARM64 | Window | 87.90 → 84.26 | 87.39 | 138.94 |
| x86_64, QEMU | `flowd` | 94.82 → 104.48 | 115.41 | 28.62 |
| x86_64, QEMU | Panel | 932.03 → 969.32 | 976.71 | 174.82 |
| x86_64, QEMU | Window | 947.21 → 970.09 | 982.94 | 174.98 |

Each of ten idle modes ran for five four-second intervals. The proxy held a TCP connection open with payload checks before and after the intervals. Totals include `flowd` and any running GTK and sing-box processes. They exclude the CLI, Xvfb, bus and generator. Summed resident set size (RSS) can count shared pages more than once. Proportional set size (PSS) assigns their cost across processes.

Medians for six candidate modes. Monitoring was on unless marked off.

| Execution | Mode | CPU, % of one core | RSS, MiB | PSS, MiB | Voluntary context switches/s |
|---|---|---:|---:|---:|---:|
| ARM64 | Offline, no UI, monitoring off | 0.000 | 11.72 | 10.41 | 1.00 |
| ARM64 | Offline, no UI | 0.000 | 11.72 | 10.41 | 2.99 |
| ARM64 | Offline, panel | 0.747 | 178.48 | 150.48 | 44.80 |
| ARM64 | Offline, window | 0.747 | 181.47 | 153.34 | 45.07 |
| ARM64 | Proxy without UI | 0.249 | 54.80 | 53.46 | 14.20 |
| ARM64 | Proxy and window | 0.498 | 224.19 | 196.04 | 30.62 |
| x86_64, QEMU | Offline, no UI, monitoring off | 0.000 | 30.45 | 28.53 | 0.99 |
| x86_64, QEMU | Offline, no UI | 0.000 | 30.45 | 28.54 | 2.98 |
| x86_64, QEMU | Offline, panel | 2.715 | 247.05 | 217.31 | 49.75 |
| x86_64, QEMU | Offline, window | 2.959 | 247.47 | 217.91 | 48.78 |
| x86_64, QEMU | Proxy without UI | 0.247 | 108.32 | 103.26 | 14.07 |
| x86_64, QEMU | Proxy and window | 4.421 | 324.02 | 291.31 | 37.92 |

At 100 CPU ticks/s, one tick in a four-second window represents about 0.25% of a core. Zero means no measured increase. The kernel had `sched_schedstats` disabled. Context switches were recorded separately from wakeups. Without a GUI or engines, all eight checks met the 0.5% CPU and 40 MiB PSS thresholds. With monitoring on, PSS fell from 12.29 to 10.41 MiB on ARM64 and rose from 27.77 to 28.54 MiB under QEMU.

## Linux GTK and SQLite history

The [GTK fixture](../../linux/flow-ui/src/tests/performance.rs) timed three calls: refreshing the list after changing the final label, alternating selection between the first and last item, and applying a prepared response. Each size had an initial fill, five warm-up pairs and 101 measured pairs. Drawing took place between iterations outside the timed interval. These values exclude input, IPC, frame wait and presentation.

| Execution | Servers | Selection p95, ms | Refresh p95, ms | Apply p95, ms | RSS after test, MiB |
|---|---:|---:|---:|---:|---:|
| ARM64 | 100 | 0.182 | 14.593 | 0.398 | 166.40 |
| ARM64 | 1,000 | 0.063 | 15.006 | 0.640 | 173.09 |
| ARM64 | 4,096 | 0.091 | 15.637 | 1.566 | 186.28 |
| x86_64, QEMU | 100 | 0.180 | 23.343 | 0.359 | 267.57 |
| x86_64, QEMU | 1,000 | 0.250 | 54.681 | 2.274 | 274.45 |
| x86_64, QEMU | 4,096 | 0.328 | 81.895 | 9.058 | 287.70 |

Both runs used software rendering and reported a missing DRI3 device. Refreshing 4,096 entries took 15.637 ms at p95 on ARM64 and 81.895 ms under QEMU. These values cannot predict latency on a physical desktop.

The [SQLite fixture](../../crates/flow-history/examples/bench_history.rs) populated 43,200 minutes of Linux history for 12 and 100 interfaces. In addition to 518,400 and 4,320,000 individual interface rows, each database contains 43,200 aggregate rows. Overall history reads that aggregate. Adding interface totals to it would double-count the bytes. The fixture checked sums, per-second coverage and reopening. Each database had nine series of 101 measurements and 303 commits. A read transaction held the previous snapshot during every concurrent write. `api_overlap` reports how often the public read API overlapped the writer in time.

Times are p95 milliseconds. The first two timings cover repeated aggregate reads. The next two cover reads concurrent with a writer. The final column shows write time during a 30-day query.

| Execution | Interfaces | Day | 30 days | Day with writer | 30 days with writer | Write |
|---|---:|---:|---:|---:|---:|---:|
| [ARM64](../reports/2.7.2-58/raw/arm64-database.json) | 12 | 0.238 | 3.286 | 0.263 | 3.462 | 1.851 |
| ARM64 | 100 | 0.232 | 3.250 | 0.263 | 3.500 | 0.913 |
| [x86_64, QEMU](../reports/2.7.2-58/raw/amd64-database.json) | 12 | 4.309 | 62.270 | 4.580 | 62.993 | 1.143 |
| x86_64, QEMU | 100 | 4.277 | 63.565 | 4.606 | 62.691 | 4.028 |

All eight concurrent read series recorded `api_overlap=101/101`. Both targets met the 12-interface p95 thresholds of under 100 ms for a day and under 300 ms for 30 days. Each total query reads one aggregate series regardless of the interface count.

Timing covers `HistoryRange::new` and `History::compare_range` on an open SQLite 3.55.0 connection. It excludes writer queue wait and IPC. As in the [daemon](../../linux/flowd/src/daemon.rs), one query reads both periods when they fit within retention. The 100-interface database under QEMU crossed a minute boundary before the first query. It retained 1,439 populated minutes in the current day, 1,440 in the preceding day and 43,199 over 30 days. The other three combinations returned 1,440 minutes in each daily interval and 43,200 over 30 days. The previous month is outside retention. The fixture separately verified all 4,363,200 rows in the larger database.

In the interrupted run under QEMU a `wrong range` assertion failed. The earlier benchmark used `History::history` and could expect an extra row after a minute boundary. The calculation error was reproduced. The original query values were unavailable. The [boundary check](TESTING.en.md#retention) now verifies each period against its exclusive upper bound.

## Linux TCP transfers

The [one-way transfer fixture](../../linux/integration/stream.py) uses blocks up to 64 KiB and verifies the payload at the receiver. Each version and architecture ran 54 combinations three times: three paths, three connection counts, two directions and three sender modes. Unpaced trials transfer a total of 128 MiB across all connections. At 100 and 1,000 Mbit/s the sender paces the transfer for about two seconds. Only the unpaced mode contributes to the capacity comparison. CPU per GiB covers proxy processes. A few ticks can change the outcome on short transfers.

With monitoring enabled the fixture compared both app counters with the payload and test protocol bytes in the stream. In the interrupted study, connection setup twice returned SOCKS5 general failure (code 1) for 0.1.0-1 on ARM64. The mode and cause remain unknown for [attempt 21](../reports/2.7.2-58/supporting/interrupted-21-arm64-old-stream.json) and [attempt 23](../reports/2.7.2-58/supporting/interrupted-23-arm64-old-stream.json). The updated fixture records phase, connection index and receiver counters on failure. It never retries a connection automatically.

In the [next run](../reports/2.7.2-58/supporting/before-arm64-stream.json) an earlier build of 0.1.0-2 also refused a connection after three successful transfers in the opposite direction. That interrupted measurement remains separate. The main run used `flowd` with fixes to [owner verification and history recording](../security/NETWORK-SAFETY.en.md#proxy-rules-and-processes). A separate receiver confirmed 12,288 connections per architecture.

In [attempt 17 of the current run](../reports/2.7.2-58/supporting/attempt-17-arm64-old-stream.json) the ARM64 baseline 0.1.0-1 completed 33 of 54 combinations. During setup for eight upload connections at 1,000 Mbit/s with monitoring off, the second connection received a SOCKS5 refusal after 0.759132 ms. The receiver had confirmed 139 handshakes. The cause is unknown. The record identifies IPC 1.2, but the fixture appends program digests only after a job completes. These 33 combinations are excluded from the calculations. The ARM64 candidate completed the measurement on its first attempt (18), followed by a successful [0.1.0-1 retry](../reports/2.7.2-58/raw/arm64-old-stream.json) (19).

Median unpaced throughput in Gbit/s. Each pair shows 0.1.0-1 first and 0.1.0-2 second. Standalone sing-box uses the 0.1.0-2 executable.

| Execution | Direction | TCP | sing-box | Flow, monitoring off | Flow, monitoring on |
|---|---|---:|---:|---:|---:|
| ARM64 | RX | 1 | 52.54 | 49.63 → 49.64 | 17.68 → 51.70 |
| ARM64 | RX | 8 | 16.90 | 16.18 → 16.42 | 31.84 → 16.00 |
| ARM64 | RX | 64 | 20.94 | 18.70 → 18.59 | 16.67 → 18.68 |
| ARM64 | TX | 1 | 53.09 | 54.38 → 57.93 | 19.99 → 53.77 |
| ARM64 | TX | 8 | 16.82 | 16.72 → 17.01 | 23.22 → 16.26 |
| ARM64 | TX | 64 | 21.93 | 19.54 → 19.73 | 17.05 → 19.02 |
| x86_64, QEMU | RX | 1 | 59.69 | 51.28 → 58.85 | 9.16 → 37.47 |
| x86_64, QEMU | RX | 8 | 16.84 | 16.87 → 17.11 | 18.11 → 16.11 |
| x86_64, QEMU | RX | 64 | 20.62 | 18.20 → 18.64 | 13.08 → 17.72 |
| x86_64, QEMU | TX | 1 | 57.24 | 58.17 → 58.83 | 9.28 → 39.57 |
| x86_64, QEMU | TX | 8 | 16.75 | 17.87 → 16.52 | 16.83 → 16.61 |
| x86_64, QEMU | TX | 64 | 20.48 | 18.58 → 18.51 | 13.04 → 16.83 |

The candidate reached 90% of standalone sing-box throughput in 16 of 24 comparisons. At 64 upload connections on ARM64, Flow reached 89.96% with monitoring off and 86.74% with it on. At the same concurrency under QEMU, monitored download and upload reached 85.94% and 82.19%. The receiver verified 1,314 handshakes in each of the four completed jobs.

None of the 12 comparisons met the target of less than 5% additional CPU time per GiB with monitoring on. ARM64 CPU time for eight download connections rose from 0.400 to 0.480 s/GiB. At this transfer size, one 10 ms CPU tick represents 0.080 s/GiB. The short transfer limits the precision of small overhead estimates.

With the sender set to 100 Mbit/s, the 18 candidate medians ranged from 98.98 to 99.95 Mbit/s on ARM64 and 98.74 to 99.97 Mbit/s under QEMU. At 1,000 Mbit/s, the ranges were 978.29–999.77 and 978.31–999.75 Mbit/s respectively.

In the [separate echo test](../../linux/integration/perf.py), the client waits for a reply before sending again. It uses a direct path to the fixture, the standalone engine and `flowd` with monitoring off. Each TCP combination has four transfers of 16 MiB per direction. RTT uses separate 1,024-byte requests. Echo rates are not comparable with continuous one-way transfer rates.

| Execution | Echo | Direct p95, ms | sing-box p95, ms | Flow p95, ms |
|---|---|---:|---:|---:|
| ARM64 | TCP / 1 | 0.080 | 0.078 | 0.116 |
| ARM64 | TCP / 8 | 0.928 | 0.770 | 0.719 |
| ARM64 | TCP / 64 | 4.928 | 5.278 | 5.799 |
| ARM64 | UDP | 0.053 | 0.265 | 0.681 |
| x86_64, QEMU | TCP / 1 | 0.048 | 0.084 | 0.127 |
| x86_64, QEMU | TCP / 8 | 0.891 | 0.658 | 0.608 |
| x86_64, QEMU | TCP / 64 | 5.000 | 4.947 | 4.860 |
| x86_64, QEMU | UDP | 0.054 | 0.485 | 1.782 |

UDP used 200 requests of 1,200 B per path. Of eight echo comparisons, only UDP under QEMU exceeded 1 ms added p95 latency. Three of six echo throughput comparisons met the target. At one TCP connection Flow reached 66.39% of standalone sing-box throughput on ARM64 and 65.41% under QEMU. At 64 connections under QEMU, it reached 76.99%.

## Linux quota and rate limiting

The [quota check](../../linux/integration/perf.py) exhausted an 8,192 B budget with 4,608 B sent and 3,584 B received. The client saw EOF after the last permitted block. Committed usage matched the limit in all four version and architecture combinations.

The 1 MiB/s cap applied to one direction at a time. After a five-second warm-up, the client measured complete echo responses over at least 60 seconds. Each cell gives minimum / median / maximum percentage deviation from the cap across three runs. Signs show direction. Extra decimal places preserve small differences without implying clock accuracy.

| Execution | Limit | 0.1.0-1, % | 0.1.0-2, % |
|---|---|---:|---:|
| ARM64 | Download | −0.000022 / −0.000010 / +0.000064 | −0.000013 / +0.000028 / +0.000083 |
| ARM64 | Upload | −0.013714 / −0.005193 / −0.002246 | −0.084858 / −0.070028 / −0.011474 |
| x86_64, QEMU | Download | −0.000094 / −0.000054 / −0.000043 | −0.000036 / −0.000019 / +0.000080 |
| x86_64, QEMU | Upload | −0.073567 / −0.000115 / +0.000042 | −0.000053 / +0.069501 / +0.071607 |

All 24 runs stayed within ±5%. The rate reached at least 2 MiB/s before activation and after expiry. Expiry was checked on the same connection. The test cannot establish short bursts within a window or the speed of a physical link.

## Linux standalone Xray and the Flow bridge

The [additional test](../../linux/integration/xhttp_perf.py) compares Xray with `flowd → sing-box → Xray` from the same kit. Both used the same local VLESS/XHTTP `packet-up` gateway without TLS, with monitoring off. Each combination ran three times. Connections were checked one at a time, then together. The timer excludes startup, connection setup and the two warm-up replies.

Each cell shows standalone Xray first and Flow second. Throughput used 16 KiB blocks totaling 2 MiB per direction per trial, with one outstanding reply per socket. RTT used 1,024-byte requests, with 384 replies per path at 1 and 8 connections and 1,536 at 64. PSS covers the local proxy processes at the end of bulk transfer, excluding the generator and server.

| Execution | TCP | Throughput p50, MiB/s | RTT p95, ms | PSS p50, MiB |
|---|---:|---:|---:|---:|
| [ARM64](../reports/2.7.2-58/supporting/xhttp-arm64.json) | 1 | 0.331 / 0.332 | 39.147 / 39.218 | 20.145 / 63.616 |
| ARM64 | 8 | 2.479 / 2.630 | 39.597 / 35.808 | 21.234 / 65.269 |
| ARM64 | 64 | 14.287 / 13.170 | 33.114 / 33.581 | 31.680 / 81.362 |
| [x86_64, QEMU](../reports/2.7.2-58/supporting/xhttp-amd64.json) | 1 | 0.299 / 0.304 | 40.017 / 39.765 | 68.064 / 177.197 |
| x86_64, QEMU | 8 | 2.327 / 2.451 | 41.935 / 40.208 | 71.289 / 181.232 |
| x86_64, QEMU | 64 | 15.454 / 16.113 | 37.262 / 36.682 | 82.281 / 225.502 |

At 64 connections on ARM64, Flow achieved 92.19% of standalone Xray throughput and added 0.467 ms at p95. Under QEMU, throughput reached 104.27% and p95 fell by 0.580 ms. Three repeats cannot establish an advantage. These comparisons are separate from the 144 primary targets. The [x86_64 pilot](../reports/2.7.2-58/supporting/pilot-xhttp-amd64.json) saw a connection reset at eight connections on standalone Xray. The cause and the peer responsible remain unknown. Both pilot warm-ups were concurrent. All 36 full trials with an individual first check completed.

## Linux UDP latency and missing replies

In the [primary trial](../../linux/integration/udp_perf.py), the candidate received **all 92,160 replies** on time per architecture across three paths. The 0.1.0-1 baseline also received every reply on ARM64. Under QEMU the baseline missed 5,523 replies at cutoff, all in the two Flow modes with 64 associations: 2,760 with monitoring off and 2,763 with it on, out of 10,240 sends in each mode.

The [previous 0.1.0-2 build](../reports/2.7.2-58/supporting/earlier-06-amd64-udp-perf.json) before the UDP owner changes missed 5,499 of 20,480 Flow replies under QEMU at 64 associations. With monitoring off, received-reply p95 was 2,190.04 ms in that build and 24.33 ms in the current one. The [ARM64](../reports/2.7.2-58/supporting/earlier-06-arm64-udp-perf.json) values were 4.79 and 3.39 ms respectively. The p95 excludes missing replies. An [earlier series](../reports/2.7.2-58/supporting/interrupted.json) under QEMU missed 9,616 replies for its 0.1.0-2 build and 7,078 for 0.1.0-1. Keep the runs separate. These results cannot predict performance on a physical x86_64 host.

Values below are p95 milliseconds from send to reading the reply. The last column counts missing replies over five trials with monitoring off and on. Standalone sing-box missed none across the six rows.

| Linux 0.1.0-2 | Associations | sing-box | Flow, monitoring off | Flow, monitoring on | Missing in Flow, off / on |
|---|---:|---:|---:|---:|---:|
| ARM64 | 1 | 0.46 | 1.88 | 1.89 | 0 / 0 |
| ARM64 | 8 | 0.47 | 1.71 | 1.71 | 0 / 0 |
| ARM64 | 64 | 0.50 | 3.39 | 3.38 | 0 / 0 |
| x86_64, QEMU | 1 | 0.62 | 1.72 | 1.72 | 0 / 0 |
| x86_64, QEMU | 8 | 0.66 | 2.44 | 2.45 | 0 / 0 |
| x86_64, QEMU | 64 | 0.77 | 24.33 | 24.37 | 0 / 0 |

The ARM64 generator sent 1,200-byte messages at a combined rate of 512 packets/s. Each four-second window scheduled 2,048 sends. Five trials per case yielded 10,240 requests. The receiver checked sequence, association, sender and payload. There were no retransmissions. `lost` counts replies absent one second after the later of nominal window end and final send. RTT percentiles exclude these missing values. With many missing replies, p95 describes a subset of requests.

All candidate sends finished within four seconds, with no duplicate replies. Two 0.1.0-1 sends under QEMU exceeded the window by 0.104 and 0.801 ms. The candidate exceeded 1 ms of added p95 latency in all 12 comparisons with standalone sing-box. The smallest difference was 1.104 ms at one association with monitoring on under QEMU. The largest was 23.607 ms at 64 associations in the same mode.

At 64 associations, median ARM64 CPU usage was 10.00% of one core for standalone sing-box, 159.69% for Flow with monitoring off and 159.68% with monitoring on. Under QEMU the values were 22.75%, 261.56% and 260.06% respectively. Median PSS in the same order was 37.70 / 52.95 / 52.98 MiB on ARM64 and 85.52 / 178.74 / 178.31 MiB under QEMU. CPU includes user and system time of the proxy processes, excluding the client and echo server. Multiple threads can exceed 100% of one core. CPU per GiB divides time by received payload, so missing replies raise the cost per unit.

With monitoring off, Flow still verifies [socket ownership](../../linux/flowd/src/identity.rs) and relays datagrams through [separate UoT channels](../../linux/flowd/src/relay/datagram.rs). The experiment cannot attribute the overhead to individual operations. These results do not support recommending this mode for UDP-intensive applications.

Both earlier ARM64 runs aborted after 37 of 45 trials. Each had received 75,776 replies before the abort. The causes of those two timeouts remain unknown. A [diagnostic repeat](../reports/2.7.2-58/supporting/diagnostic-arm64-udp-perf.json) captured a different case with eight associations. Before the final send, the generator was 2.202 ms behind schedule and 0.248 ms past the cutoff. It stopped after sending 2,047 of 2,048 packets and receiving 2,040 replies, without waiting for the rest. The [previous-version control](../reports/2.7.2-58/supporting/diagnostic-arm64-old-udp-perf.json) passed. The main run retains the original send deadline as a separate criterion. It permits less than one second of catch-up time and records each send delay.

### Late replies

A [separate series](../../linux/integration/udp_tail.py) used 64 associations, waited up to 15 seconds and retained individual reply times. Each path and rate had three windows without retransmissions. On [ARM64](../reports/2.7.2-58/supporting/udp-tail-arm64.json), all 32,256 replies met the first cutoff. Under [QEMU](../reports/2.7.2-58/supporting/udp-tail-amd64.json), every path met that cutoff at 128 and 256 packets/s.

| x86_64 under QEMU, 512 packets/s | By first cutoff | Later, within 15 s | Unanswered at 15 s | Received replies p95, ms |
|---|---:|---:|---:|---:|
| sing-box | 6,144 | 0 | 0 | 0.69 |
| Flow, monitoring off | 6,144 | 0 | 0 | 25.06 |
| Flow, monitoring on | 6,144 | 0 | 0 | 24.13 |

All 32,256 replies met the first cutoff on the current build under QEMU. In the [previous build](../reports/2.7.2-58/supporting/earlier-06-udp-tail-amd64.json) at 512 packets/s, out of 12,288 requests in both Flow modes, 3,262 replies came late and **125 were still missing after 15 seconds**. In the [earlier trial](../reports/2.7.2-58/supporting/before-udp-tail-amd64.json) all 3,669 late replies arrived by the extended cutoff. The earlier losses remain unexplained.

### Gateway observations in a separate trial

The [delivery check](../../linux/integration/udp_delivery.py) recorded sequence numbers on the test gateway. Each path ran six windows of 2,048 sends at 512 packets/s. After each window, the client checked the TCP control connections and sent fresh probes. No timed packet was retransmitted.

| Execution | Path | Sent | By first cutoff | Later | Missing after 15 s | Closed connections |
|---|---|---:|---:|---:|---:|---:|
| [ARM64](../reports/2.7.2-58/supporting/udp-delivery-arm64.json) | sing-box | 12,288 | 12,288 | 0 | 0 | 0 |
| ARM64 | Flow, monitoring off | 12,288 | 12,288 | 0 | 0 | 0 |
| ARM64 | Flow, monitoring on | 12,288 | 12,288 | 0 | 0 | 0 |
| [x86_64, QEMU](../reports/2.7.2-58/supporting/udp-delivery-amd64.json) | sing-box | 12,288 | 12,288 | 0 | 0 | 0 |
| x86_64, QEMU | Flow, monitoring off | 12,288 | 12,288 | 0 | 0 | 0 |
| x86_64, QEMU | Flow, monitoring on | 12,288 | 12,288 | 0 | 0 | 0 |

On both architectures the gateway confirmed receiving every request and sending each reply. Every reply met the first cutoff, all new probes passed and UDP buffer error counters did not increase. The [previous build under QEMU](../reports/2.7.2-58/supporting/earlier-06-udp-delivery-amd64.json) recorded 6,321 late replies out of 24,576 Flow requests. Repeat on physical x86_64 hardware.

## Separate GTK 4 and Qt 6 comparison

The [ARM64 C++ prototypes](../../linux/integration/toolkit/window.cpp) displayed 4,096 servers using GTK 4.22.4 with libadwaita 1.9.1 and Qt 6.10.2 Widgets. The [fixture](../../linux/integration/toolkit/series.py) alternated startup order in 30 pairs per display backend and scale. Each process checked forward and backward focus and 40 synthetic selections. The p95 across 1,200 selections stops at the graph draw callback. Actual frame presentation time is unknown.

| Environment | p95 GTK / Qt, ms | First draw p50 GTK / Qt, ms | PSS p50 GTK / Qt, MiB |
|---|---:|---:|---:|
| [Wayland 100%](../reports/2.7.2-58/supporting/toolkit30-wayland-1.json) | 9.70 / 0.82 | 56.11 / 36.09 | 43.98 / 31.98 |
| [Wayland 200%](../reports/2.7.2-58/supporting/toolkit30-wayland-2.json) | 10.26 / 0.33 | 44.73 / 22.70 | 45.83 / 43.38 |
| [X11 100%](../reports/2.7.2-58/supporting/toolkit30-x11-1.json) | 9.82 / 1.21 | 77.01 / 41.71 | 134.61 / 32.03 |
| [X11 200%](../reports/2.7.2-58/supporting/toolkit30-x11-2.json) | 9.77 / 0.36 | 66.38 / 34.88 | 133.85 / 37.02 |

Qt reached the draw callback earlier. The PSS gap was largest on X11. The package ships one Rust client using GTK and libadwaita. These prototype measurements do not measure that client. System caches were retained. Cold starts, Orca and physical displays need separate testing.

## File sizes

| Kit | ARM64, MiB | x86_64, MiB |
|---|---:|---:|
| Mac: DMG / app files | 64.91 / 144.66 | 68.20 / 149.82 |
| Linux: full DEB / RPM | 19.49 / 29.07 | 22.88 / 32.04 |
| Linux: full package files | 80.92 | 86.96 |
| Linux: headless DEB / RPM | 11.70 / 17.67 | 13.73 / 19.37 |
| Linux: headless files | 49.45 | 53.12 |

1 MiB = 1,048,576 bytes. [Exact file sizes](../reports/2.7.2-58/supporting/builds.json) exclude the extra space for system dependencies and filesystem overhead. Adding the GUI or Xray to headless requires separate packages.
