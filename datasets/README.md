# Datasets Directory

- `datasets/raw/`: Target directory for generated or sample raw `.log` files (`auth.log`, `nginx.log`, `syslog.log`) and separate `labels.csv`.
- `datasets/processed/`: Target directory for exported feature matrices (`features.csv`).

Large generated `.log` and `.csv` files are excluded from Git via `.gitignore` to keep the repository lightweight. Generate reproducible datasets anytime with:

```bash
python -m logsentinel generate --events 4000 --seed 42
```
