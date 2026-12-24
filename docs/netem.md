# The netem emulator as a training network

The emulator (`~/Desktop/projects/cyber/ips-workspace/netemDocker`) writes `capture/run_<ts>.pcap` and `capture/schedule_<ts>.json`. Talos reads both. Nothing in the emulator's repository is changed by any command below except the captures it writes itself.

**What has been run:** only step 4 (the import), on the one pcap present today, `run_20260701_205602` (200 s, 3 attack windows), into a throwaway lake. The schedules of 3 and 4 July have no pcap beside them, so they cannot be used. Steps 1 to 3 and 5 to 9 have **not** been run; steps 7 and 8 are tested on synthetic tables only.

## Commands, in order

Set once:

```bash
EMU=~/Desktop/projects/cyber/ips-workspace/netemDocker
cd ~/Desktop/projects/cyber/talos-fixes      # or wherever this code is checked out
source .venv/bin/activate
```

### 1. Start the emulator (not run)

```bash
(cd $EMU && docker compose up -d --build)
```

Builds the images and starts `victim`, `attacker`, `ws`, `cap`, `ctl`. The first build downloads packages.

### 2. Capture runs (not run)

One command per run, one at a time, each with a new seed (2 is used):

```bash
(cd $EMU && docker compose exec ctl python3 /scripts/run_scenario.py --seed 3)
```

Writes one pcap and one schedule to `$EMU/capture/`. About 45 minutes each (`--cap_seconds 2700`). Repeat with `--seed 4`, `--seed 5`; step 8 says whether more are needed. Never run two at once: the importer refuses runs that overlap in time.

Disk: **estimated** from the script's page sizes, not measured, about 1 GB per 45-minute run, and the import keeps a second copy in the lake. Check the first pcap with `ls -lh $EMU/capture` before capturing more.

### 3. Stop the emulator (not run)

```bash
(cd $EMU && docker compose down)
```

Frees its memory before extraction.

### 4. Lake, declaration and import

```bash
talos init ./lake          # only if there is no lake yet; writes config.yml
```

Add to `config.yml` (without it every stage looks under `sources/datasets/`):

```yaml
datasets:
  netem-lab:
    source: netem
```

```bash
talos netem import --from $EMU/capture --dataset netem-lab
```

Copies each pcap and its schedule into `sources/netem/raw/netem-lab/` and makes that directory read-only. Refuses a pcap with no schedule, a schedule whose windows fall outside its pcap, an unknown attack family, a run that overlaps another in time, and changed contents for a run already imported. Running it again adds only new runs.

### 5. Extract (not run)

```bash
talos extract netem-lab
```

Runs Zeek 8.2.1 in Docker, one pcap at a time, into `sources/netem/extracted/`. Copies each pcap to `/tmp` while it works. Time and memory are not measured.

### 6. Convert (not run)

```bash
talos convert --dataset netem-lab
```

Writes `sources/netem/parquet/.../run_<ts>/conn.parquet`: one capture per run, which is what splits and time blocks use.

### 7. Label (not run on real data)

```bash
talos label --dataset netem-lab --method netem
```

Writes `sources/netem/labelled/<feature space>/netem/netem-lab/conn.parquet`. After adding runs, repeat steps 4 to 6 and then this with `--force`: the inputs changed, so it will not overwrite silently.

It stops if a capture has no schedule, an imported run has no parquet, or a window matched no flow.

| Flow | Label |
|---|---|
| attacker and that window's victim, starting within the window ± 1 s | the family: `dos_syn`, `dos_slow` to `dos`; `bruteforce` to `brute_force`; `portscan`, `portscan_svc` to `portscan` (outside core-5, `out-of-space`) |
| brute force with no payload sent | `label_executed` false, left out of training and scoring |
| involves the attacker but matches no window | `uncertain`, left out |
| anything else | benign, by construction |

This differs from the emulator's `label_flows.py`, which gives an attacker flow outside every window the nearest window's family.

Before going on, look at a sample of each family by hand (the notes feed step 9).

### 8. Coverage (not run on real data)

```bash
talos netem coverage --dataset netem-lab
```

Per family: flows, distinct 10-minute blocks, runs, how many blocks are short of 10, and about how many more runs that is at the rate seen so far. Below 10 blocks in netem as the test domain, the protocol's outcome is inconclusive. From the script's timings, expect to need roughly 2 to 4 runs of 45 minutes; this report is the answer, not that guess.

### 9. Admit (not run)

`talos admit` compares netem with domains already admitted, which are labelled by `schedule` while netem is labelled by `netem`. It takes each dataset's method from an experiment file. `experiments/xdg/experiment.yaml` stays unchanged until netem is admitted, so use a copy:

```bash
cp experiments/xdg/experiment.yaml /tmp/netem-admit.yaml
```

Add under `datasets:` in the copy (`audit` means neither training nor holdout):

```yaml
  netem-lab:
    role: audit
    labels: netem
```

```bash
talos admit --dataset netem-lab --reference cic-ids-2017 cic-ids-2018 \
  --experiment /tmp/netem-admit.yaml --cap-per-family 200000 \
  --label-check benign="..." --label-check dos="..." --label-check brute_force="..." \
  --licence "own capture" --source-record "netemDocker, seeds ..."
```

Writes an admission report under `reports/admission/`; changes nothing else. It needs the CIC labelled tables in the same lake, which this machine does not have. The cap keeps the references within about 2.5 GB of free RAM; that has not been measured, so lower it if the process is killed. To audit netem alone first, use `--dataset netem-lab --method netem` with no `--reference`; that cannot give a plain `admit`.

Only after reading the report: add `netem-lab` to `experiments/xdg/experiment.yaml` with `labels: netem` and the role you decide on.

## What this network can and cannot say

- One victim, one attacker, one benign host, one subnet. Any address-free regularity of that setup can be learned in place of the attack.
- No DDoS and no botnet. It can only contribute to `dos` and `brute_force` comparisons; port scans are never scored under core-5.
- Benign traffic is `curl` and SSH loops from a script: a false positive rate measured on it says little about a real network.
- The attacks are a handful of tools with a few parameter values. More runs add time blocks and ordering, not new behaviour.
- Benign is correct by construction only as far as the emulator attacks from that one address.
- Capture is on the victim's interface, so traffic between other hosts is not seen.
