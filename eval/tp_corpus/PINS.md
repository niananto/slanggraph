# ToolPartition corpus pins

Each repository is vendored at `eval/tp_corpus/vendor/<owner>__<repo>@<sha12>/` (git-ignored;
recreate with `git clone` + `git checkout <commit>`). `toolpartition.corpus verify` checks
that every checkout is clean and at its pin. Candidates come from the user's
`source/candidates.yaml` (H2H-273).

| Repository | Commit | Commit date | License | Tools |
| --- | --- | --- | --- | --- |
| `kukapay/dune-analytics-mcp` | `6425872d69ce545bffd9b0d1e998c0083be8acab` | 2025-05-04 | MIT | `run_query` |
| `sunriseapps/imagesorcery-mcp` | `2f77957a0671a5cf30d90285c7024ae229d86917` | 2026-05-19 | MIT | `blur`, `crop` |
| `hyperb1iss/lucidity-mcp` | `cdcb184bf1e0b59f118fa41011d266d8f29fb4ff` | 2025-03-19 | Apache-2.0 | `analyze_changes` |
| `adhikasp/mcp-git-ingest` | `cd392d5bee561b3978cc2acf6b1305c6d377812f` | 2025-01-26 | MIT | `git_directory_structure`, `git_read_important_files` |
| `yzfly/mcp-python-interpreter` | `84ac42d33a6ef80d768c100d033fe9b118c4787c` | 2026-07-02 | MIT | `list_installed_packages` |
| `dschuler36/reaper-mcp-server` | `96be16df70c4229e2c0e3fa76983b8c378e782b5` | 2026-09-01 | MIT | `analyze_audio_files` |
| `tomekkorbak/strava-mcp-server` | `126e9a1225d6702b9aff874418621d778c218617` | 2025-06-05 | MIT | `get_activities` |
| `antoinebou12/uml-mcp` | `e3c007de860f0e4cdc9ed98e18e0fe84bba8d532` | 2026-09-04 | MIT | `generate_uml` |
