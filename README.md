# SSH Brute-Force Detection Lab

![Python](https://img.shields.io/badge/Python-3.10%2B-1e5b9a?logo=python&logoColor=white) ![Focus](https://img.shields.io/badge/Focus-Detection-173b63) ![Status](https://img.shields.io/badge/Status-Learning%20lab-446b8a)

A defensive, local-only detector that counts failed SSH password-authentication events by source address and reports addresses meeting a configurable threshold. It does not contact, block, or otherwise interact with any network host.

## Objectives

- Identify repeated SSH password failures in Linux authentication logs.
- Make threshold-based alerting behavior easy to test with a fixture.
- Distinguish an alerting signal from confirmed malicious activity.

## Requirements

- Python 3.10 or newer; standard library only
- A local copy of an authorized `auth.log` or `secure` file

## Installation and usage

```bash
git clone https://github.com/CavidOsmanov/ssh-brute-force-detection.git
cd ssh-brute-force-detection
python3 src/detect_ssh_failures.py data/sample_auth.log --threshold 5
python3 src/detect_ssh_failures.py data/sample_auth.log --threshold 3
```

The detector counts the matching lines in the entire input file; it does not infer a time window, user attribution, or a confirmed brute-force incident. Tune thresholds to the environment and investigate correlated evidence before escalating.

## Practical implementation

`src/detect_ssh_failures.py` parses standard OpenSSH `Failed password` messages, groups attempts by source IP, and prints `ALERT` when the count meets or exceeds `--threshold`. The fixture uses reserved documentation addresses and synthetic entries.

With threshold `3`, the bundled fixture should report `192.0.2.55` with four failed attempts. This is a deterministic fixture check, not an observed attack.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Screenshots

No screenshots are included yet. Capture your own run in `docs/screenshots/` if useful, after removing sensitive details.

## Results and findings

On the included synthetic fixture, four failures from `192.0.2.55` cross a threshold of three. Record any real lab run’s source, log range, threshold rationale, and false-positive review here. Do not auto-block addresses based on this script.

## Lessons learned

- Threshold-only detections can create false positives and miss slow or distributed activity.
- Time context, account names, success events, and endpoint context improve triage.
- An alert is a lead for investigation, not proof of compromise.

## License

MIT. See [LICENSE](LICENSE).
