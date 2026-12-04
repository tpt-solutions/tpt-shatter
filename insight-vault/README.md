# insight-vault

Analytics storage layout for the anonymized feed. Not deployed; see todo.md, Phase 8.

Current layout (written by `tpt-shatter-node`, not by files in this directory):

- `state_dir/analytics.jsonl`: one timestamped JSON line per event that passed the
  anonymization policy and the k-anonymity gate. Only policy-approved fields are present.
  This is the durable copy; the in-memory strata view is rebuilt from it on open.
- `export_dir/<file>.csv`: scheduled or manual count and sum exports (`export-analytics`),
  suppressing groups under k and guarding against spreadsheet formula injection.

Retention: events older than `retention_secs` are purged from the log and the view.

This directory stays empty until deployment decides whether the feed log moves here
(Phase 12). Do not place raw records, fragments, or token material in it.
