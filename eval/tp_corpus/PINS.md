# ToolPartition corpus pins

Each repository is vendored at `eval/tp_corpus/vendor/<owner>__<repo>@<sha12>/` (git-ignored;
recreate with `git clone` + `git checkout <commit>`). `toolpartition.corpus verify` checks
that every checkout is clean and at its pin. Candidates come from the user's
`source/candidates.yaml` (H2H-273).

| Repository | Commit | Commit date | License | Tools |
| --- | --- | --- | --- | --- |
| `adhikasp/mcp-git-ingest` | `cd392d5bee561b3978cc2acf6b1305c6d377812f` | 2025-01-26 | MIT | `git_directory_structure`, `git_read_important_files` |
| `antoinebou12/uml-mcp` | `e3c007de860f0e4cdc9ed98e18e0fe84bba8d532` | 2026-09-04 | MIT | `generate_uml`, `generate_uml_image` |
| `dschuler36/reaper-mcp-server` | `96be16df70c4229e2c0e3fa76983b8c378e782b5` | 2026-09-01 | MIT | `analyze_audio_files` |
| `fengin/image-gen-server` | `4ec89fefef82133c46642679e5a284d176452730` | 2025-07-17 | MIT | `generate_image` |
| `hyperb1iss/lucidity-mcp` | `cdcb184bf1e0b59f118fa41011d266d8f29fb4ff` | 2025-03-19 | Apache-2.0 | `analyze_changes` |
| `kukapay/dune-analytics-mcp` | `6425872d69ce545bffd9b0d1e998c0083be8acab` | 2025-05-04 | MIT | `run_query` |
| `openags/paper-search-mcp` | `234678ab231074a7977320978ee0496dcdaddd1f` | 2026-08-17 | MIT | `download_arxiv`, `download_base`, `download_citeseerx`, `download_doaj`, `download_hal`, `download_scihub`, `download_semantic`, `download_ssrn`, `download_with_fallback`, `download_zenodo`, `read_arxiv_paper`, `read_base_paper`, `read_citeseerx_paper`, `read_doaj_paper`, `read_hal_paper`, `read_iacr_paper`, `read_semantic_paper`, `read_ssrn_paper`, `read_zenodo_paper` |
| `qhdrl12/mcp-server-gemini-image-generator` | `398037c39eae698f3cb0b306a7206746931d146e` | 2026-03-16 | MIT | `generate_image_from_text`, `transform_image_from_encoded`, `transform_image_from_file` |
| `QuantGeekDev/docker-mcp` | `6dada7feb35543c0d335b84a02559b5d55fe4b85` | 2024-12-14 | MIT | `deploy-compose` |
| `sunriseapps/imagesorcery-mcp` | `2f77957a0671a5cf30d90285c7024ae229d86917` | 2026-05-19 | MIT | `blur`, `crop`, `detect`, `fill`, `find`, `overlay`, `resize` |
| `taylorwilsdon/google_workspace_mcp` | `54b1c56f7f9912ce32681460d7ca38f9c2a37564` | 2026-09-06 | MIT | `create_drive_file`, `download_chat_attachment`, `draft_gmail_message`, `import_to_google_doc`, `import_to_google_sheets`, `import_to_google_slides`, `send_gmail_message`, `update_drive_file` |
| `tomekkorbak/strava-mcp-server` | `126e9a1225d6702b9aff874418621d778c218617` | 2025-06-05 | MIT | `get_activities` |
| `yzfly/mcp-python-interpreter` | `84ac42d33a6ef80d768c100d033fe9b118c4787c` | 2026-07-02 | MIT | `install_package`, `list_installed_packages`, `run_python_file` |
