# Dataset

## Selected telemetry

This project analyses the OTRF Security-Datasets APT29 Windows Day 1 dataset:

`apt29_evals_day1_manual_2020-05-01225525.json`

Source project: https://github.com/OTRF/Security-Datasets

The dataset is public research telemetry associated with the APT29 evaluation scenario. Consult the source repository for dataset documentation and usage context.

## Local setup

1. Obtain the dataset from the OTRF Security-Datasets repository.
2. Place the JSON-lines file in this directory.
3. Run `python scripts/analyze_events.py` from the repository root.

The raw file is approximately 367 MB and is excluded from GitHub. Do not commit the dataset to this repository; this folder contains documentation only.
