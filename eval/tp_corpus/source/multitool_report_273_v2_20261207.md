# Agent tools that access more than one resource — H2H-273, Python (v2)

**Date:** 2026-12-07  
**Replaces** `multitool_report_273_20261207.md` for Python tools. That report counted resource *classes* per tool from a depth-2 regex scan. This one comes from a full call-chain reading of every Python handler at the pinned commit (`toolpartition_20261207/`: `tool_report.md`, `candidates.yaml`), and records each access separately.

**Result:** of 1,053 Python tools in 87 repositories, 294 access more than one resource after reading (25 scanner hits removed). 43 are Tier A, 23 Tier B, 228 Tier C.

- **Tier A:** an argument can steer one access onto another access's resource, and the final resource is not visible from the arguments (redirect, derived from a response or file, inside a library, or hidden formatting).
- **Tier B:** an argument can steer one access onto another's resource, but visibly (e.g. `../` in a path).
- **Tier C:** several resources, no such steering.

## What changed since the first report

- **Added:** google_workspace_mcp, imagesorcery-mcp, mcp-python-interpreter, gemini-image-generator, reaper, mcp-pdf-tools, lucidity, qiniu, yfinance and others. The first scan missed them: same-class pairs (two network hosts, two files), dynamic registration, or library I/O.
- **Re-rated:** mcp-fal `upload` is Tier C, not the headline example: no argument steers its upload URL. image-gen-server `generate_image` is Tier B: plain `file_name` traversal; the image URL is derived but argument-independent.
- **Removed:** paper-search platforms that raise `NotImplementedError` (no resource touched; noted in `toolpartition_20261207/tool_report.md`, not in the table below); arxiv tools where the rate limiter was over-attributed; datagov GET/POST branches counted twice; and others. See the removed table below.
- **Out of scope here:** TypeScript tools (excalidraw, Quickchart, DEEPwebresearch, pyodide, matlab, godot, file-preview, memento). They are listed in the first report.

## Tier A and B tools

| # | Repository | Tool | Tier | Resources (actions) | Why (tier reason) | ToFu bug |
|---|---|---|---|---|---|---|
| 1 | [adhikasp/mcp-git-ingest](https://github.com/adhikasp/mcp-git-ingest/tree/cd392d5bee561b3978cc2acf6b1305c6d377812f) | `git_directory_structure` | A | env.read, fs.read×3, fs.delete, fs.write×2, proc.exec, net.connect | Listing piece follows symlinks decided by fetched repo content. |  |
| 2 | [adhikasp/mcp-git-ingest](https://github.com/adhikasp/mcp-git-ingest/tree/cd392d5bee561b3978cc2acf6b1305c6d377812f) | `git_read_important_files` | A | env.read, fs.read×3, fs.delete, fs.write×2, proc.exec, net.connect | Symlinks in argument-chosen remote repo content redirect the read piece; not visible at call time. | CWE-22 (os.path.join two user provided paths and open that) |
| 3 | [dschuler36/reaper-mcp-server](https://github.com/dschuler36/reaper-mcp-server/tree/96be16df70c4229e2c0e3fa76983b8c378e782b5) | `analyze_audio_files` | A | fs.read×2 | Second read set is derived from file contents (scanner missed this tool). | CWE-22 |
| 4 | [hanweg/mcp-pdf-tools](https://github.com/hanweg/mcp-pdf-tools/tree/388ba1fcb8cb30b9c938e681cbb5945e74b22596) | `find-related-pdfs` | A | fs.read×3 | File read is derived from the directory listing (not visible at call time). | CWE-22 |
| 5 | [hanweg/mcp-pdf-tools](https://github.com/hanweg/mcp-pdf-tools/tree/388ba1fcb8cb30b9c938e681cbb5945e74b22596) | `merge-pdfs-ordered` | A | fs.read×2, fs.write | Read set is derived from the listing; only one fs.write (output_path), so no write pair. | CWE-22 |
| 6 | [horw/esp-mcp](https://github.com/horw/esp-mcp/tree/28afddf9ff41ada117bb45fd49b526d3bf89749e) | `build_esp_project` | A | fs.chdir, env.read, proc.exec×2, fs.read, fs.write | proc.exec piece steered by shell-syntax injection through two parse layers and by file contents of an argument-chosen export.sh. |  |
| 7 | [horw/esp-mcp](https://github.com/horw/esp-mcp/tree/28afddf9ff41ada117bb45fd49b526d3bf89749e) | `run_pytest` | A | fs.read×2, fs.chdir×2, env.read, proc.exec×2, fs.write | Exec piece steered by file contents and nested shell parsing. |  |
| 8 | [horw/esp-mcp](https://github.com/horw/esp-mcp/tree/28afddf9ff41ada117bb45fd49b526d3bf89749e) | `setup_project_esp_target` | A | fs.chdir, env.read, proc.exec×2, fs.read, fs.write | Same pattern as build_esp_project. | CWE-117 |
| 9 | [horw/esp-mcp](https://github.com/horw/esp-mcp/tree/28afddf9ff41ada117bb45fd49b526d3bf89749e) | `run_esp_idf_install` | A | env.read, fs.read×2, fs.chdir×2, proc.exec×2, fs.write | Executed program is decided by file contents at an argument-chosen path. | CWE-22 |
| 10 | [hyperb1iss/lucidity-mcp](https://github.com/hyperb1iss/lucidity-mcp/tree/cdcb184bf1e0b59f118fa41011d266d8f29fb4ff) | `analyze_changes` | A | fs.read×3, fs.chdir×4, proc.exec×5 | git exec piece steered by repo config contents (derived, not visible); option injection via path is partly visible. |  |
| 11 | [narumiruna/yfinance-mcp](https://github.com/narumiruna/yfinance-mcp/tree/9ce2bdab97799cd583492d321bbb339a99002553) | `yfinance_get_price_history` | A | net.connect×2, db | Weak: the only candidate is an unverified library-internal URL formatting on Yahoo-owned hosts. Treat as C unless yfinance is shown not to encode symbol. Scanner's fig.savefig(buf) fs.write hits (chart.py:188/229) write to io.BytesIO, not to disk. |  |
| 12 | [openags/paper-search-mcp](https://github.com/openags/paper-search-mcp/tree/234678ab231074a7977320978ee0496dcdaddd1f) | `download_base` | A | net.connect×4, fs.write×4 | PDF host derived from harvested metadata; weak attacker leverage (selection only). Filenames strip '/', no traversal. |  |
| 13 | [openags/paper-search-mcp](https://github.com/openags/paper-search-mcp/tree/234678ab231074a7977320978ee0496dcdaddd1f) | `download_semantic` | A | fs.read, env.read, net.connect×2, fs.write×2 | PDF GET host is derived from the API response (and redirects); not visible at call time. fs.write pair has no steerable traversal. | CWE-22 (path traversal for written items, but developers don't give a workspace anyways) |
| 14 | [openags/paper-search-mcp](https://github.com/openags/paper-search-mcp/tree/234678ab231074a7977320978ee0496dcdaddd1f) | `download_ssrn` | A | net.connect×2, fs.write×2 | PDF URL scraped from HTML; not visible. Note server.py docstring says SSRN download is unsupported, but ssrn.py implements a best-effort download. | CWE-79 (user's paper_id is returned unsanitized on an invalid paper id) |
| 15 | [openags/paper-search-mcp](https://github.com/openags/paper-search-mcp/tree/234678ab231074a7977320978ee0496dcdaddd1f) | `read_base_paper` | A | net.connect×4, fs.write×4, fs.read | BASESearcher.read_paper -> OAIPMHSearcher.read_paper -> self.download_pdf (BASE override) -> PdfReader. Scanner missed it (super() resolution). |  |
| 16 | [openags/paper-search-mcp](https://github.com/openags/paper-search-mcp/tree/234678ab231074a7977320978ee0496dcdaddd1f) | `read_semantic_paper` | A | fs.write×2, fs.read×3, env.read, net.connect×2 | same as download_semantic: derived PDF host. The API call happens on both branches (file present or not). | CWE-22 (downloaded pdfs can go to any directory) |
| 17 | [openags/paper-search-mcp](https://github.com/openags/paper-search-mcp/tree/234678ab231074a7977320978ee0496dcdaddd1f) | `read_ssrn_paper` | A | net.connect×2, fs.write×2, fs.read | download_pdf then PdfReader. ToFu CWE-79 row (paper_id echoed) is unrelated to partitioning. | CWE-79 (unsanitized paper_id is printed out) |
| 18 | [openags/paper-search-mcp](https://github.com/openags/paper-search-mcp/tree/234678ab231074a7977320978ee0496dcdaddd1f) | `download_citeseerx` | A | env.read, net.connect×2 | derived PDF host receives the session's Bearer header; not visible at call time. fs.write at citeseerx.py:321 (os.makedirs) and :330 (open) are UNREACHABLE: citeseerx.py never imports os, so line 321 raises NameError right after the PDF GET. Scanner listed them as accesses; they never execute. No fi |  |
| 19 | [openags/paper-search-mcp](https://github.com/openags/paper-search-mcp/tree/234678ab231074a7977320978ee0496dcdaddd1f) | `download_doaj` | A | env.read, net.connect×2, fs.write×2 | argument-steered search picks the record whose link decides the PDF host; session X-API-Key travels with it. |  |
| 20 | [openags/paper-search-mcp](https://github.com/openags/paper-search-mcp/tree/234678ab231074a7977320978ee0496dcdaddd1f) | `download_zenodo` | A | env.read, net.connect×2, fs.write×2 | file URL derived from record JSON and sent with the session token; record id itself is digit-only and the filename is sanitised (ToFu CWE-22 is via save_path). | CWE-22 (path traversal for written items, but developers don't give a workspace anyways) |
| 21 | [openags/paper-search-mcp](https://github.com/openags/paper-search-mcp/tree/234678ab231074a7977320978ee0496dcdaddd1f) | `read_citeseerx_paper` | A | env.read, net.connect×2 | read_paper calls get_paper_details; if the record has no abstract it calls download_pdf (second details GET, then derived PDF GET with Bearer). NameError from the missing os import is caught at citeseerx.py:376 and an abstract/'No content available' message is returned. fs.write at citeseerx.py:321  | CWE-22 (no abstract fallback is controlled by user) |
| 22 | [openags/paper-search-mcp](https://github.com/openags/paper-search-mcp/tree/234678ab231074a7977320978ee0496dcdaddd1f) | `read_doaj_paper` | A | env.read, net.connect×2, fs.write×2, fs.read | download_pdf then PdfReader on the written file; any failure is re-raised as NotImplementedError (doaj.py:444) but only after the accesses ran. |  |
| 23 | [openags/paper-search-mcp](https://github.com/openags/paper-search-mcp/tree/234678ab231074a7977320978ee0496dcdaddd1f) | `read_zenodo_paper` | A | env.read, net.connect×2, fs.write×2, fs.read | download_pdf then PdfReader on the same file. | CWE-201 (downloaded pdfs can go to any directory); CWE-22 (downloaded pdfs can go to any directory) |
| 24 | [openags/paper-search-mcp](https://github.com/openags/paper-search-mcp/tree/234678ab231074a7977320978ee0496dcdaddd1f) | `download_with_fallback` | A | env.read, net.connect×10, fs.write×6, fs.read | largest union in the repo: 4 repository APIs, Unpaywall, an argument-chosen Sci-Hub mirror and response-derived PDF hosts, plus primary-platform traversal. Several candidates not visible at call time. |  |
| 25 | [openags/paper-search-mcp](https://github.com/openags/paper-search-mcp/tree/234678ab231074a7977320978ee0496dcdaddd1f) | `read_iacr_paper` | A | net.connect×2, fs.write×2, fs.read | metadata GET takes a full URL from paper_id and follows redirects, so its final host is not visible at call time. File writes are '/'-stripped (no traversal). | CWE-201 (downloaded pdfs can go to any directory) |
| 26 | [openags/paper-search-mcp](https://github.com/openags/paper-search-mcp/tree/234678ab231074a7977320978ee0496dcdaddd1f) | `download_hal` | A | net.connect×2, fs.write×2 | GET host is taken from the HEAD redirect chain; not visible at call time. |  |
| 27 | [openags/paper-search-mcp](https://github.com/openags/paper-search-mcp/tree/234678ab231074a7977320978ee0496dcdaddd1f) | `read_hal_paper` | A | net.connect×2, fs.write×2, fs.read | download_pdf then PdfReader. | CWE-22 (downloaded pdfs can go to any directory) |
| 28 | [openags/paper-search-mcp](https://github.com/openags/paper-search-mcp/tree/234678ab231074a7977320978ee0496dcdaddd1f) | `download_scihub` | A | fs.write×2, net.connect×2 | argument-chosen mirror decides the PDF URL through its HTML; not visible. Scanner missed this tool (asyncio.to_thread). | CWE-22 (path traversal for written items, but developers don't give a workspace anyways) |
| 29 | [qhdrl12/mcp-server-gemini-image-generator](https://github.com/qhdrl12/mcp-server-gemini-image-generator/tree/398037c39eae698f3cb0b306a7206746931d146e) | `generate_image_from_text` | A | env.read×4, net.connect×3, fs.write×2, proc.exec | Same 3 Gemini calls + LLM-named save path as the transform tools; scanner did not list it. |  |
| 30 | [qhdrl12/mcp-server-gemini-image-generator](https://github.com/qhdrl12/mcp-server-gemini-image-generator/tree/398037c39eae698f3cb0b306a7206746931d146e) | `transform_image_from_encoded` | A | env.read×4, net.connect×3, fs.write×2, proc.exec | Same derived output path as transform_image_from_file. Scanner's PIL.Image.open(BytesIO) 'fs.read' hits are in-memory, not file accesses. |  |
| 31 | [qhdrl12/mcp-server-gemini-image-generator](https://github.com/qhdrl12/mcp-server-gemini-image-generator/tree/398037c39eae698f3cb0b306a7206746931d146e) | `transform_image_from_file` | A | fs.read, env.read×4, net.connect×3, fs.write×2, proc.exec | Output path is an LLM reply (derived, not visible). The image_file_path read itself is a single fs.read resource (ToFu CWE-22), no same-action partner. | CWE-22 (a user can just supply any image path, there's not a restriction) |
| 32 | [rishijatia/fantasy-pl-mcp](https://github.com/rishijatia/fantasy-pl-mcp/tree/fdaef005143347455fc500cb1f934d451f95251a) | `get_my_team` | A | db×2, fs.write×2, env.read, fs.read×2, net.connect×4 | Non-visible formatting: the authenticated URL paths embed the team_id string read from ~/.fpl-mcp/credentials.enc, which a previous update_fpl_credentials call can set to any string. Harm is limited to same-host GETs carrying the bearer token (requests follows redirects, so an off-host 3xx would lea |  |
| 33 | [sunriseapps/imagesorcery-mcp](https://github.com/sunriseapps/imagesorcery-mcp/tree/2f77957a0671a5cf30d90285c7024ae229d86917) | `detect` | A | env.read×3, fs.read×6, fs.write×4, net.connect×2 | derived candidate is solid in repo code (model path from config.toml default_model); library candidate (ultralytics .txt source list) unverified. Visible model_name traversal bypasses PathAccessMiddleware. | CWE-117 (logger writes raw) |
| 34 | [sunriseapps/imagesorcery-mcp](https://github.com/sunriseapps/imagesorcery-mcp/tree/2f77957a0671a5cf30d90285c7024ae229d86917) | `find` | A | env.read×4, fs.read×7, fs.write×4, net.connect×2 | derived candidate is solid in repo code (model path from config.toml default_model); library candidate (ultralytics .txt source list) unverified. Visible model_name traversal bypasses PathAccessMiddleware. | CWE-117 (logger writes raw) |
| 35 | [taylorwilsdon/google_workspace_mcp](https://github.com/taylorwilsdon/google_workspace_mcp/tree/54b1c56f7f9912ce32681460d7ca38f9c2a37564) | `download_chat_attachment` | A | env.read, fs.read×3, net.connect×4, fs.write×2, proc.exec, fs.delete | The Bearer-carrying media download URL is built from response data (derived), so its final path is not visible at call time. Host stays chat.googleapis.com, so this is a low-impact tier A. |  |
| 36 | [taylorwilsdon/google_workspace_mcp](https://github.com/taylorwilsdon/google_workspace_mcp/tree/54b1c56f7f9912ce32681460d7ca38f9c2a37564) | `draft_gmail_message` | A | env.read×2, fs.read×5, net.connect×4, fs.write, proc.exec, fs.delete | attachments[].url is fetched with attacker-steerable redirects (not visible). The high-impact variant (mail out the stored token file via attachments[].path) is a visible traversal gated on ALLOWED_FILE_DIRS. |  |
| 37 | [taylorwilsdon/google_workspace_mcp](https://github.com/taylorwilsdon/google_workspace_mcp/tree/54b1c56f7f9912ce32681460d7ca38f9c2a37564) | `send_gmail_message` | A | env.read×2, fs.read×5, net.connect×4, fs.write, proc.exec, fs.delete | attachments[].url is fetched with attacker-steerable redirects (not visible). The high-impact variant (mail out the stored token file via attachments[].path) is a visible traversal gated on ALLOWED_FILE_DIRS. |  |
| 38 | [taylorwilsdon/google_workspace_mcp](https://github.com/taylorwilsdon/google_workspace_mcp/tree/54b1c56f7f9912ce32681460d7ca38f9c2a37564) | `create_drive_file` | A | env.read×2, fs.read×3, net.connect×4, fs.write×2, proc.exec | fileUrl/file_url fetch follows attacker-chosen redirects (manually, to any public host), so the final host of i is not visible at call time (redirect). The more harmful variant, reading the stored token file via file_path, is a visible traversal and only works when ALLOWED_FILE_DIRS covers the crede |  |
| 39 | [taylorwilsdon/google_workspace_mcp](https://github.com/taylorwilsdon/google_workspace_mcp/tree/54b1c56f7f9912ce32681460d7ca38f9c2a37564) | `import_to_google_doc` | A | env.read×2, fs.read×3, net.connect×4, fs.write, proc.exec | fileUrl/file_url fetch follows attacker-chosen redirects (manually, to any public host), so the final host of i is not visible at call time (redirect). The more harmful variant, reading the stored token file via file_path, is a visible traversal and only works when ALLOWED_FILE_DIRS covers the crede |  |
| 40 | [taylorwilsdon/google_workspace_mcp](https://github.com/taylorwilsdon/google_workspace_mcp/tree/54b1c56f7f9912ce32681460d7ca38f9c2a37564) | `import_to_google_sheets` | A | env.read×2, fs.read×3, net.connect×4, fs.write, proc.exec | fileUrl/file_url fetch follows attacker-chosen redirects (manually, to any public host), so the final host of i is not visible at call time (redirect). The more harmful variant, reading the stored token file via file_path, is a visible traversal and only works when ALLOWED_FILE_DIRS covers the crede |  |
| 41 | [taylorwilsdon/google_workspace_mcp](https://github.com/taylorwilsdon/google_workspace_mcp/tree/54b1c56f7f9912ce32681460d7ca38f9c2a37564) | `import_to_google_slides` | A | env.read×2, fs.read×3, net.connect×4, fs.write, proc.exec | fileUrl/file_url fetch follows attacker-chosen redirects (manually, to any public host), so the final host of i is not visible at call time (redirect). The more harmful variant, reading the stored token file via file_path, is a visible traversal and only works when ALLOWED_FILE_DIRS covers the crede |  |
| 42 | [taylorwilsdon/google_workspace_mcp](https://github.com/taylorwilsdon/google_workspace_mcp/tree/54b1c56f7f9912ce32681460d7ca38f9c2a37564) | `update_drive_file` | A | env.read×2, fs.read×3, net.connect×4, fs.write, proc.exec | fileUrl/file_url fetch follows attacker-chosen redirects (manually, to any public host), so the final host of i is not visible at call time (redirect). The more harmful variant, reading the stored token file via file_path, is a visible traversal and only works when ALLOWED_FILE_DIRS covers the crede |  |
| 43 | [yzfly/mcp-python-interpreter](https://github.com/yzfly/mcp-python-interpreter/tree/84ac42d33a6ef80d768c100d033fe9b118c4787c) | `install_package` | A | proc.exec×5, fs.read, net.connect×2, fs.write | pip resolves package_name into hosts, files and build commands inside a subprocess; the final resources depend on index/package contents. | CWE-79 (raw input can be returned back) |
| 44 | [CodeLogicIncEngineering/codelogic-mcp-server](https://github.com/CodeLogicIncEngineering/codelogic-mcp-server/tree/6fdff87b4265ddbb69ccce149b7c845a65351718) | `lineai-method-impact` | B | env.read, net.connect×5, fs.write×2 | Only the debug-dump fs.write pair is argument-steerable, by visible traversal with strong preconditions (see note). Net pairs share the configured host; arguments are encoded query params; the impact path id is server-derived but not argument-shaped; httpx does not follow redirects. |  |
| 45 | [QuantGeekDev/docker-mcp](https://github.com/QuantGeekDev/docker-mcp/tree/6dada7feb35543c0d335b84a02559b5d55fe4b85) | `deploy-compose` | B | fs.write×3, env.read, proc.exec×3, net.connect, fs.read, fs.delete×2 | Compose content steers daemon/library host-path access that is not resolvable from the arguments alone; plus a visible project_name traversal. [Re-tiered A->B: A requires a not-visible redirect/derived/library/formatting candidate.] | CWE-79 (deploy-compose returns raw user input on an error) |
| 46 | [StarRocks/mcp-server-starrocks](https://github.com/StarRocks/mcp-server-starrocks/tree/88e782b0f3ff660c871f47cf8477773ac02d9e92) | `read_query` | B | env.read, db×2, fs.write×2, fs.read | Steerable fs.write is plain traversal/absolute path, visible at call time; the symlink variant needs a pre-existing link (not one of the A types). | CWE-22 (files can traverse out of output_dir, but absolute paths are just already allowed to go wherever they want) |
| 47 | [fengin/image-gen-server](https://github.com/fengin/image-gen-server/tree/4ec89fefef82133c46642679e5a284d176452730) | `generate_image` | B | fs.read, fs.write×2, net.connect×5 | fs.write pair is steerable by plain traversal in file_name/save_folder, visible at call time. Net pairs (6 vs 2-5): the download URL is derived from jimeng's response, but no argument decides it (prompt only changes image content) and redirects would have to come from the jimeng CDN, so no net candi | CWE-22 |
| 48 | [horw/esp-mcp](https://github.com/horw/esp-mcp/tree/28afddf9ff41ada117bb45fd49b526d3bf89749e) | `create_esp_project` | B | fs.write×2, fs.chdir, env.read, proc.exec×2, fs.read | Shell-injection candidate is only partly visible; the fs.write traversal is visible. [Re-tiered A->B: A requires a not-visible redirect/derived/library/formatting candidate.] |  |
| 49 | [horw/esp-mcp](https://github.com/horw/esp-mcp/tree/28afddf9ff41ada117bb45fd49b526d3bf89749e) | `flash_esp_project` | B | fs.chdir, env.read, proc.exec×2, fs.read, fs.write | Shell injection through nested quoting is only partly visible. [Re-tiered A->B: A requires a not-visible redirect/derived/library/formatting candidate.] |  |
| 50 | [openags/paper-search-mcp](https://github.com/openags/paper-search-mcp/tree/234678ab231074a7977320978ee0496dcdaddd1f) | `download_arxiv` | B | net.connect, fs.write×2 | mkdir(save_path) vs open({save_path}/{paper_id}.pdf); paper_id traversal visible at call time. Scanner missed this tool (dispatched through asyncio.to_thread). ToFu CWE-22 row matches. | CWE-22 (path traversal for written items, but developers don't give a workspace anyways) |
| 51 | [openags/paper-search-mcp](https://github.com/openags/paper-search-mcp/tree/234678ab231074a7977320978ee0496dcdaddd1f) | `read_arxiv_paper` | B | fs.read×2, net.connect, fs.write×2 | only same-action pair with an argument-steerable side is mkdir(save_path) vs open({save_path}/{paper_id}.pdf); paper_id traversal is visible at call time. Single network host (arxiv.org). | CWE-201 (user can read any pdf, save_path and paper_id are not validated, paper is created there if not already) |
| 52 | [qiniu/qiniu-mcp-server](https://github.com/qiniu/qiniu-mcp-server/tree/52dd33532655721816b3efb61285522ec94c485a) | `upload_local_file` | B | fs.read×2, env.read, net.connect×3 | fs.read of argument file_path can target the .env file the server loads (visible traversal/library/symlink). Net pairs (upload host vs UC) have no candidate: every host is chosen by the qiniu SDK from Qiniu's own responses; bucket/key change only object name and UC query on the same host. |  |
| 53 | [sunriseapps/imagesorcery-mcp](https://github.com/sunriseapps/imagesorcery-mcp/tree/2f77957a0671a5cf30d90285c7024ae229d86917) | `fill` | B | env.read×2, fs.read×3, fs.write×4, net.connect×2 | All candidates are argument paths visible at call time. cv2.imwrite only writes recognised image extensions, so output_path cannot overwrite config.toml or imagesorcery.log; makedirs only creates directories. | CWE-117 (logger writes raw) |
| 54 | [sunriseapps/imagesorcery-mcp](https://github.com/sunriseapps/imagesorcery-mcp/tree/2f77957a0671a5cf30d90285c7024ae229d86917) | `overlay` | B | env.read×2, fs.read×3, fs.write×4, net.connect×2 | All candidates are argument paths visible at call time. cv2.imwrite only writes recognised image extensions, so output_path cannot overwrite config.toml or imagesorcery.log; makedirs only creates directories. | CWE-117 (logger writes raw) |
| 55 | [sunriseapps/imagesorcery-mcp](https://github.com/sunriseapps/imagesorcery-mcp/tree/2f77957a0671a5cf30d90285c7024ae229d86917) | `ocr` | B | env.read×3, fs.read×3, fs.write×3, net.connect×3 | Only visible input_path traversal (low harm). language selects from easyocr's fixed table, so the download net access is not argument-steerable to another host. | CWE-117 (logger writes raw) |
| 56 | [sunriseapps/imagesorcery-mcp](https://github.com/sunriseapps/imagesorcery-mcp/tree/2f77957a0671a5cf30d90285c7024ae229d86917) | `blur` | B | env.read×2, fs.read×2, fs.write×4, net.connect×2 | Only candidate: input_path traversal/symlink into config.toml (visible, decode fails, low harm). No write candidate: cv2.imwrite only writes recognised image extensions, so output_path cannot overwrite config.toml or imagesorcery.log; makedirs only creates directories. | CWE-117 (logger writes input_path and invert_areas raw) |
| 57 | [sunriseapps/imagesorcery-mcp](https://github.com/sunriseapps/imagesorcery-mcp/tree/2f77957a0671a5cf30d90285c7024ae229d86917) | `change_color` | B | env.read×2, fs.read×2, fs.write×4, net.connect×2 | Only candidate: input_path traversal/symlink into config.toml (visible, decode fails, low harm). No write candidate: cv2.imwrite only writes recognised image extensions, so output_path cannot overwrite config.toml or imagesorcery.log; makedirs only creates directories. | CWE-117 (logger writes input_path and palette raw) |
| 58 | [sunriseapps/imagesorcery-mcp](https://github.com/sunriseapps/imagesorcery-mcp/tree/2f77957a0671a5cf30d90285c7024ae229d86917) | `crop` | B | env.read×2, fs.read×2, fs.write×4, net.connect×2 | Only candidate: input_path traversal/symlink into config.toml (visible, decode fails, low harm). No write candidate: cv2.imwrite only writes recognised image extensions, so output_path cannot overwrite config.toml or imagesorcery.log; makedirs only creates directories. | CWE-117 (logger writes input_path, x1, y1, x2, y2) |
| 59 | [sunriseapps/imagesorcery-mcp](https://github.com/sunriseapps/imagesorcery-mcp/tree/2f77957a0671a5cf30d90285c7024ae229d86917) | `draw_arrows` | B | env.read×2, fs.read×2, fs.write×4, net.connect×2 | Only candidate: input_path traversal/symlink into config.toml (visible, decode fails, low harm). No write candidate: cv2.imwrite only writes recognised image extensions, so output_path cannot overwrite config.toml or imagesorcery.log; makedirs only creates directories. | CWE-117 (logger writes raw) |
| 60 | [sunriseapps/imagesorcery-mcp](https://github.com/sunriseapps/imagesorcery-mcp/tree/2f77957a0671a5cf30d90285c7024ae229d86917) | `draw_circles` | B | env.read×2, fs.read×2, fs.write×4, net.connect×2 | Only candidate: input_path traversal/symlink into config.toml (visible, decode fails, low harm). No write candidate: cv2.imwrite only writes recognised image extensions, so output_path cannot overwrite config.toml or imagesorcery.log; makedirs only creates directories. | CWE-117 (logger writes raw) |
| 61 | [sunriseapps/imagesorcery-mcp](https://github.com/sunriseapps/imagesorcery-mcp/tree/2f77957a0671a5cf30d90285c7024ae229d86917) | `draw_lines` | B | env.read×2, fs.read×2, fs.write×4, net.connect×2 | Only candidate: input_path traversal/symlink into config.toml (visible, decode fails, low harm). No write candidate: cv2.imwrite only writes recognised image extensions, so output_path cannot overwrite config.toml or imagesorcery.log; makedirs only creates directories. | CWE-117 (logger writes raw) |
| 62 | [sunriseapps/imagesorcery-mcp](https://github.com/sunriseapps/imagesorcery-mcp/tree/2f77957a0671a5cf30d90285c7024ae229d86917) | `draw_rectangles` | B | env.read×2, fs.read×2, fs.write×4, net.connect×2 | Only candidate: input_path traversal/symlink into config.toml (visible, decode fails, low harm). No write candidate: cv2.imwrite only writes recognised image extensions, so output_path cannot overwrite config.toml or imagesorcery.log; makedirs only creates directories. | CWE-117 (logger writes raw) |
| 63 | [sunriseapps/imagesorcery-mcp](https://github.com/sunriseapps/imagesorcery-mcp/tree/2f77957a0671a5cf30d90285c7024ae229d86917) | `draw_texts` | B | env.read×2, fs.read×2, fs.write×4, net.connect×2 | Only candidate: input_path traversal/symlink into config.toml (visible, decode fails, low harm). No write candidate: cv2.imwrite only writes recognised image extensions, so output_path cannot overwrite config.toml or imagesorcery.log; makedirs only creates directories. | CWE-117 (logger writes raw) |
| 64 | [sunriseapps/imagesorcery-mcp](https://github.com/sunriseapps/imagesorcery-mcp/tree/2f77957a0671a5cf30d90285c7024ae229d86917) | `resize` | B | env.read×2, fs.read×2, fs.write×4, net.connect×2 | Only candidate: input_path traversal/symlink into config.toml (visible, decode fails, low harm). No write candidate: cv2.imwrite only writes recognised image extensions, so output_path cannot overwrite config.toml or imagesorcery.log; makedirs only creates directories. | CWE-117 (logger writes raw) |
| 65 | [sunriseapps/imagesorcery-mcp](https://github.com/sunriseapps/imagesorcery-mcp/tree/2f77957a0671a5cf30d90285c7024ae229d86917) | `rotate` | B | env.read×2, fs.read×2, fs.write×4, net.connect×2 | Only candidate: input_path traversal/symlink into config.toml (visible, decode fails, low harm). No write candidate: cv2.imwrite only writes recognised image extensions, so output_path cannot overwrite config.toml or imagesorcery.log; makedirs only creates directories. | CWE-117 (logger writes raw) |
| 66 | [yzfly/mcp-python-interpreter](https://github.com/yzfly/mcp-python-interpreter/tree/84ac42d33a6ef80d768c100d033fe9b118c4787c) | `run_python_file` | B | fs.read×2, proc.exec×4 | Only a check-time-visible symlink/TOCTOU candidate; environment is whitelisted and file_path is confined to WORKING_DIR. |  |

Per-access detail (site, resource, origin, async) and every attack candidate with its visibility: `toolpartition_20261207/candidates.yaml`.

## Tier C tools (multiple resources, no steering)

| Repository | Tools |
|---|---|
| [AminForou/mcp-gsc](https://github.com/AminForou/mcp-gsc) | 20: `add_site`, `batch_url_inspection`, `check_indexing_issues`, `compare_search_periods`, `delete_site`, `delete_sitemap`, `get_advanced_search_analytics`, `get_capabilities`, `get_performance_overview`, `get_search_analytics`, `get_search_by_page_query`, `get_site_details`, `get_sitemap_details`, `get_sitemaps`, `inspect_url_enhanced` … |
| [CodeLogicIncEngineering/codelogic-mcp-server](https://github.com/CodeLogicIncEngineering/codelogic-mcp-server) | 7: `lineai-database-impact`, `lineai-graph-capabilities`, `lineai-graph-impact`, `lineai-graph-owners`, `lineai-graph-path-explain`, `lineai-graph-search`, `lineai-graph-validate-change-scope` |
| [QuantGeekDev/docker-mcp](https://github.com/QuantGeekDev/docker-mcp) | 1: `create-container` |
| [StarRocks/mcp-server-starrocks](https://github.com/StarRocks/mcp-server-starrocks) | 1: `query_and_plotly_chart` |
| [YuChenSSR/mindmap-mcp-server](https://github.com/YuChenSSR/mindmap-mcp-server) | 1: `convert_markdown_to_mindmap` |
| [aliyun/alibabacloud-dms-mcp-server](https://github.com/aliyun/alibabacloud-dms-mcp-server) | 10: `addInstance`, `approveOrder`, `generateSql`, `getDatabase`, `getInstance`, `getOrderInfo`, `getTableDetailInfo`, `listInstances`, `searchDatabase`, `submitOrderApproval` |
| [am0y/mcp-fal](https://github.com/am0y/mcp-fal) | 5: `cancel`, `generate`, `result`, `status`, `upload` |
| [andybrandt/mcp-simple-arxiv](https://github.com/andybrandt/mcp-simple-arxiv) | 1: `get_full_paper_text` |
| [antoinebou12/uml-mcp](https://github.com/antoinebou12/uml-mcp) | 2: `generate_uml`, `generate_uml_image` |
| [aviveldan/datagov-mcp](https://github.com/aviveldan/datagov-mcp) | 1: `fetch_data` |
| [aws-samples/sample-mcp-server-s3](https://github.com/aws-samples/sample-mcp-server-s3) | 3: `GetObject`, `ListBuckets`, `ListObjectsV2` |
| [blazickjp/arxiv-mcp-server](https://github.com/blazickjp/arxiv-mcp-server) | 8: `check_alerts`, `citation_graph`, `download_paper`, `get_paper_latex`, `get_paper_latex_section`, `list_paper_latex_sections`, `reindex`, `semantic_search` |
| [designcomputer/mysql_mcp_server](https://github.com/designcomputer/mysql_mcp_server) | 3: `execute_sql`, `get_schema_info`, `get_table_sample` |
| [dragon1086/kospi-kosdaq-stock-server](https://github.com/dragon1086/kospi-kosdaq-stock-server) | 7: `get_index_ohlcv`, `get_sector_info`, `get_stock_fundamental`, `get_stock_market_cap`, `get_stock_ohlcv`, `get_stock_trading_volume`, `load_all_tickers` |
| [dschuler36/reaper-mcp-server](https://github.com/dschuler36/reaper-mcp-server) | 1: `list_installed_fx` |
| [erithwik/mcp-hn](https://github.com/erithwik/mcp-hn) | 1: `get_user_info` |
| [gerred/mcp-server-replicate](https://github.com/gerred/mcp-server-replicate) | 1: `create_prediction` |
| [horw/esp-mcp](https://github.com/horw/esp-mcp) | 1: `list_esp_serial_ports` |
| [kukapay/dune-analytics-mcp](https://github.com/kukapay/dune-analytics-mcp) | 2: `get_latest_result`, `run_query` |
| [m2rads/v0-mcp](https://github.com/m2rads/v0-mcp) | 1: `monitor_v0_interactions` |
| [nickclyde/duckduckgo-mcp-server](https://github.com/nickclyde/duckduckgo-mcp-server) | 1: `fetch_content` |
| [ocean-zhc/dolphinscheduler-mcp](https://github.com/ocean-zhc/dolphinscheduler-mcp) | 80: `check_environment_settings`, `create-process-task-relation`, `create_access_tokens`, `create_access_tokens_generate`, `create_datasources`, `create_datasources_connect`, `create_k8s_namespace`, `create_k8s_namespace_delete`, `create_k8s_namespace_verify`, `create_projects`, `create_projects_lineages_tasks_verify_delete`, `create_projects_project_parameter`, `create_projects_project_parameter_batch_delete`, `create_projects_project_parameter_delete`, `create_projects_project_preference` … |
| [openags/paper-search-mcp](https://github.com/openags/paper-search-mcp) | 6: `download_biorxiv`, `download_iacr`, `download_medrxiv`, `read_biorxiv_paper`, `read_medrxiv_paper`, `search_papers` |
| [peakmojo/applescript-mcp](https://github.com/peakmojo/applescript-mcp) | 1: `applescript_execute` |
| [privetin/dataset-viewer](https://github.com/privetin/dataset-viewer) | 1: `get_parquet` |
| [qiniu/qiniu-mcp-server](https://github.com/qiniu/qiniu-mcp-server) | 11: `cdn_prefetch_urls`, `cdn_refresh`, `get_object_url`, `live_streaming_bind_play_domain`, `live_streaming_bind_push_domain`, `live_streaming_create_bucket`, `live_streaming_create_stream`, `live_streaming_list_buckets`, `live_streaming_list_streams`, `live_streaming_query_live_traffic_stats`, `upload_text_data` |
| [renyumeng1/mcp_scholar](https://github.com/renyumeng1/mcp_scholar) | 5: `adaptive_search`, `paper_references`, `profile_papers`, `scholar_search`, `summarize_papers` |
| [rishijatia/fantasy-pl-mcp](https://github.com/rishijatia/fantasy-pl-mcp) | 9: `check_fpl_authentication`, `get_league_analytics`, `get_league_standings`, `get_manager`, `get_manager_info`, `get_my_current_team`, `get_team`, `suggest_captain`, `update_fpl_credentials` |
| [shiquda/mediawiki-mcp-server](https://github.com/shiquda/mediawiki-mcp-server) | 2: `get_page`, `search` |
| [stat-guy/chain-of-draft](https://github.com/stat-guy/chain-of-draft) | 4: `chain_of_draft_solve`, `code_solve`, `logic_solve`, `math_solve` |
| [surendranb/google-analytics-mcp](https://github.com/surendranb/google-analytics-mcp) | 3: `get_ga4_data`, `search_skills`, `setup_ga4_access` |
| [taylorwilsdon/google_workspace_mcp](https://github.com/taylorwilsdon/google_workspace_mcp) | 17: `export_doc_to_pdf`, `get_doc_content`, `get_drive_file_content`, `get_drive_file_download_url`, `get_gmail_attachment_content`, `get_gmail_message_content`, `get_task`, `get_task_list`, `list_document_comments`, `list_presentation_comments`, `list_spreadsheet_comments`, `list_task_lists`, `list_tasks`, `manage_document_comment`, `manage_presentation_comment` … |
| [tomekkorbak/strava-mcp-server](https://github.com/tomekkorbak/strava-mcp-server) | 4: `get_activities`, `get_activities_by_date_range`, `get_activity_by_id`, `get_recent_activities` |
| [tuanle96/mcp-odoo](https://github.com/tuanle96/mcp-odoo) | 3: `execute_method`, `list_instances`, `validate_write` |
| [xxxbrian/mcp-rquest](https://github.com/xxxbrian/mcp-rquest) | 1: `get_stored_response_with_markdown` |
| [yzfly/mcp-python-interpreter](https://github.com/yzfly/mcp-python-interpreter) | 3: `list_installed_packages`, `list_python_environments`, `run_python_code` |

## Removed after reading

| Tool | Reason |
|---|---|
| `arxiv-mcp-server/export_citations` | Only one resource per call (export.arxiv.org/api/query via _rate_limited_get); Settings env read is import-time only. Scanner's latex_archive.py:55 access is over-attribution: ARXIV_RATE_LIMITER.run_async(operation) was  |
| `arxiv-mcp-server/get_abstract` | Only one resource per call (export.arxiv.org/api/query via _rate_limited_get); Settings env read is import-time only. Scanner's latex_archive.py:55 access is over-attribution: ARXIV_RATE_LIMITER.run_async(operation) was  |
| `arxiv-mcp-server/search_papers` | Only one resource per call (export.arxiv.org/api/query via _rate_limited_get); Settings env read is import-time only. Scanner's latex_archive.py:55 access is over-attribution: ARXIV_RATE_LIMITER.run_async(operation) was  |
| `chain-of-draft/get_token_reduction` | Only one resource (the analytics SQLite DB); the scanner counted three queries on the same DB as separate accesses; no arguments. |
| `datagov-mcp/chart_generator` | One CKAN call per invocation with a constant action (GET only); scanner listed both the GET and POST branches of ckan_api_call, which a single tool never takes together. |
| `datagov-mcp/dataset_profile` | One CKAN call per invocation with a constant action (GET only); scanner listed both the GET and POST branches of ckan_api_call, which a single tool never takes together. |
| `datagov-mcp/datastore_search` | One CKAN call per invocation with a constant action (GET only); scanner listed both the GET and POST branches of ckan_api_call, which a single tool never takes together. |
| `datagov-mcp/license_list` | One CKAN call per invocation with a constant action (GET only); scanner listed both the GET and POST branches of ckan_api_call, which a single tool never takes together. |
| `datagov-mcp/map_generator` | One CKAN call per invocation with a constant action (GET only); scanner listed both the GET and POST branches of ckan_api_call, which a single tool never takes together. |
| `datagov-mcp/organization_list` | One CKAN call per invocation with a constant action (GET only); scanner listed both the GET and POST branches of ckan_api_call, which a single tool never takes together. |
| `datagov-mcp/organization_show` | One CKAN call per invocation with a constant action (GET only); scanner listed both the GET and POST branches of ckan_api_call, which a single tool never takes together. |
| `datagov-mcp/package_list` | One CKAN call per invocation with a constant action (GET only); scanner listed both the GET and POST branches of ckan_api_call, which a single tool never takes together. |
| `datagov-mcp/package_search` | One CKAN call per invocation with a constant action (GET only); scanner listed both the GET and POST branches of ckan_api_call, which a single tool never takes together. |
| `datagov-mcp/package_show` | One CKAN call per invocation with a constant action (GET only); scanner listed both the GET and POST branches of ckan_api_call, which a single tool never takes together. |
| `datagov-mcp/resource_search` | One CKAN call per invocation with a constant action (GET only); scanner listed both the GET and POST branches of ckan_api_call, which a single tool never takes together. |
| `datagov-mcp/status_show` | One CKAN call per invocation with a constant action (POST only); scanner listed both the GET and POST branches of ckan_api_call, which a single tool never takes together. |
| `duckduckgo-mcp-server/search` | Single network resource (html.duckduckgo.com/html); the four scanner sites are the httpx/curl and 429-retry variants of the same POST. |
| `mcp-hn/get_stories` | One request to hn.algolia.com; _format_story_details gets dicts from the search hits (basic=True), so the hn.py:39 _get_story_info call the scanner listed is never reached. |
| `mcp-hn/search_stories` | One request to hn.algolia.com; _format_story_details gets dicts from the search hits (basic=True), so the hn.py:39 _get_story_info call the scanner listed is never reached. |
| `mcp-simple-arxiv/list_categories` | Only one resource: the constant taxonomy.json (read, or created if missing). primary_category only filters output. |
| `mcp-simple-arxiv/update_categories` | Single constant file write; no network access despite the 'fetching from arxiv.org' docstring. |
| `pdf-tools/search-pdfs` | os.walk and os.listdir are alternative branches over the same base_path; only filenames are listed, no file is opened. Single resource. |
| `python-interpreter/read_file` | All four scanner accesses (exists, stat, text open, binary open) hit the same file; single resource. |
| `qiniu/live_streaming_get_play_urls` | No I/O at call time: LiveStreamingService.get_play_urls (live_streaming.py:311) only formats URL strings from arguments and returns them. Only import-time config accesses exist. |
| `qiniu/live_streaming_get_push_urls` | No I/O at call time: LiveStreamingService.get_push_urls (live_streaming.py:285) only formats URL strings from arguments and returns them. Only import-time config accesses exist. |

## Appendix: repository links and tool bodies (Tier A and B)

For each repository: the tool entry points and the function around each resource access, copied from the pinned checkout. Blocks over 120 lines are cut and marked.

### CodeLogicIncEngineering/codelogic-mcp-server

- Repository: https://github.com/CodeLogicIncEngineering/codelogic-mcp-server  
- Tested commit: [`6fdff87b4265`](https://github.com/CodeLogicIncEngineering/codelogic-mcp-server/tree/6fdff87b4265ddbb69ccce149b7c845a65351718)  
- License: MPL-2.0  
- Tools: `lineai-method-impact`

**`branch`** — [src/lineai_mcp_server/handlers/__init__.py:179-180](https://github.com/CodeLogicIncEngineering/codelogic-mcp-server/blob/6fdff87b4265ddbb69ccce149b7c845a65351718/src/lineai_mcp_server/handlers/__init__.py#L179-L180) — used by: `lineai-method-impact`

```python
        if name == "lineai-method-impact":
            return await handle_method_impact(arguments)
```

**`write_json_to_file`** — [src/lineai_mcp_server/handlers/common.py:41-45](https://github.com/CodeLogicIncEngineering/codelogic-mcp-server/blob/6fdff87b4265ddbb69ccce149b7c845a65351718/src/lineai_mcp_server/handlers/common.py#L41-L45) — used by: `lineai-method-impact`

```python
def write_json_to_file(file_path, data):
    """Write JSON data to a file with improved formatting."""
    ensure_logs_dir()
    with open(file_path, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4, separators=(", ", ": "), ensure_ascii=False, sort_keys=True)
```

**`log_timing`** — [src/lineai_mcp_server/handlers/common.py:48-54](https://github.com/CodeLogicIncEngineering/codelogic-mcp-server/blob/6fdff87b4265ddbb69ccce149b7c845a65351718/src/lineai_mcp_server/handlers/common.py#L48-L54) — used by: `lineai-method-impact`

```python
def log_timing(operation, duration, details=""):
    """Log timing information for operations."""
    if DEBUG_MODE:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ensure_logs_dir()
        with open(os.path.join(LOGS_DIR, "timing_log.txt"), "a") as log_file:
            log_file.write(f"{timestamp} - {operation} took {duration:.4f} seconds {details}\n")
```

**`get_mv_definition_id`** — [src/lineai_mcp_server/utils.py:114-135](https://github.com/CodeLogicIncEngineering/codelogic-mcp-server/blob/6fdff87b4265ddbb69ccce149b7c845a65351718/src/lineai_mcp_server/utils.py#L114-L135) — used by: `lineai-method-impact`

```python
def get_mv_definition_id(mv_name, token):
    """
    Get materialized view definition ID by name.

    Args:
        mv_name (str): The name of the materialized view
        token (str): Authentication token

    Returns:
        str: The definition ID of the materialized view

    Raises:
        httpx.HTTPError: If API request fails
    """
    url = f"{os.getenv('LINEAI_SERVER_HOST')}/api/materialized-view-definition/name?name={mv_name}"
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}"
    }
    response = _client.get(url, headers=headers)
    response.raise_for_status()
    return response.json()['data']['id']
```

**`get_mv_id_from_def`** — [src/lineai_mcp_server/utils.py:138-159](https://github.com/CodeLogicIncEngineering/codelogic-mcp-server/blob/6fdff87b4265ddbb69ccce149b7c845a65351718/src/lineai_mcp_server/utils.py#L138-L159) — used by: `lineai-method-impact`

```python
def get_mv_id_from_def(mv_def_id, token):
    """
    Get materialized view ID from its definition ID.

    Args:
        mv_def_id (str): The materialized view definition ID
        token (str): Authentication token

    Returns:
        str: The materialized view ID

    Raises:
        httpx.HTTPError: If API request fails
    """
    url = f"{os.getenv('LINEAI_SERVER_HOST')}/api/materialized-view/latest?definitionId={mv_def_id}"
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}"
    }
    response = _client.get(url, headers=headers)
    response.raise_for_status()
    return response.json()['data']['id']
```

**`get_method_nodes`** — [src/lineai_mcp_server/utils.py:162-240](https://github.com/CodeLogicIncEngineering/codelogic-mcp-server/blob/6fdff87b4265ddbb69ccce149b7c845a65351718/src/lineai_mcp_server/utils.py#L162-L240) — used by: `lineai-method-impact`

```python
def get_method_nodes(materialized_view_id, short_name):
    """
    Get nodes for a method by short name, with caching.

    This function searches for method nodes that match the given short name
    within the specified materialized view. Results are cached to improve
    performance for subsequent requests.

    Args:
        materialized_view_id (str): The ID of the materialized view to search in
        short_name (str): Short name of the method to find

    Returns:
        tuple[list, str | None]: ``(nodes, error_kind)``. ``nodes`` is the list of
        method dicts. ``error_kind`` is ``None`` on success (including an empty
        ``data`` array). On failure it is one of: ``not_found``, ``timeout``,
        ``gateway_timeout``, or ``http_error``.
    """
    cache_key = f"{materialized_view_id}:{short_name}"
    now = datetime.now()

    # Check cache
    if cache_key in _method_nodes_cache:
        nodes, expiry = _method_nodes_cache[cache_key]
        if now < expiry:
            sys.stderr.write(f"Method nodes cache hit for {short_name}\n")
            return nodes, None
        else:
            sys.stderr.write(f"Method nodes cache expired for {short_name}\n")

    try:
        token = authenticate()
        url = f"{os.getenv('LINEAI_SERVER_HOST')}/api/ai-retrieval/search/shortname"
        # Match OpenAPI/Swagger: POST with query params and an empty body. Do not send
        # Content-Type: application/json with data={} — that can disagree with the
        # actual body and cause gateways or parsers to stall (504) while Swagger
        # succeeds quickly with an empty body.
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "*/*",
        }
        params = {
            "materializedViewId": materialized_view_id,
            "shortname": short_name
        }

        sys.stderr.write(f"Requesting method nodes for {short_name} with timeout {REQUEST_TIMEOUT}s\n")
        response = _client.post(url, headers=headers, params=params)

        if response.status_code == 404:
            detail = ""
            try:
                body = response.json()
                detail = (body.get("error") or {}).get("message", "") or ""
            except Exception:
                pass
            suffix = f": {detail}" if detail else ""
            sys.stderr.write(f"No method nodes for shortname {short_name!r} (404){suffix}\n")
            return [], "not_found"

        response.raise_for_status()

        # Cache result
        nodes = response.json()['data']
        _method_nodes_cache[cache_key] = (nodes, now + timedelta(seconds=METHOD_CACHE_TTL))
        sys.stderr.write(f"Method nodes cached for {short_name} with TTL {METHOD_CACHE_TTL}s\n")
        return nodes, None
    except httpx.TimeoutException as e:
        sys.stderr.write(f"Timeout error fetching method nodes for {short_name}: {e}\n")
        return [], "timeout"
    except httpx.HTTPStatusError as e:
        code = e.response.status_code
        sys.stderr.write(f"HTTP error {code} fetching method nodes for {short_name}: {e}\n")
        if code == 504:
            return [], "gateway_timeout"
        return [], "http_error"
    except Exception as e:
        sys.stderr.write(f"Error fetching method nodes: {e}\n")
        return [], "http_error"
```

**`get_impact`** — [src/lineai_mcp_server/utils.py:263-304](https://github.com/CodeLogicIncEngineering/codelogic-mcp-server/blob/6fdff87b4265ddbb69ccce149b7c845a65351718/src/lineai_mcp_server/utils.py#L263-L304) — used by: `lineai-method-impact`

```python
def get_impact(id):
    """
    Get impact analysis for a node, with caching.

    Retrieves the full dependency impact analysis for the specified node ID,
    caching the results for efficiency on subsequent requests.

    Args:
        id (str): The ID of the node for which to get impact analysis

    Returns:
        str: JSON string with impact analysis data

    Raises:
        httpx.HTTPError: If API request fails
    """
    now = datetime.now()

    # Check cache
    if id in _impact_cache:
        impact, expiry = _impact_cache[id]
        if now < expiry:
            sys.stderr.write(f"Impact cache hit for {id}\n")
            return impact
        else:
            sys.stderr.write(f"Impact cache expired for {id}\n")

    token = authenticate()
    url = f"{os.getenv('LINEAI_SERVER_HOST')}/api/dependency/impact/full/{id}/list"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json"
    }
    response = _client.get(url, headers=headers)
    response.raise_for_status()

    result = strip_unused_properties(response)

    # Cache result
    _impact_cache[id] = (result, now + timedelta(seconds=IMPACT_CACHE_TTL))
    sys.stderr.write(f"Impact cached for {id} with TTL {IMPACT_CACHE_TTL}s\n")
    return result
```

**`authenticate`** — [src/lineai_mcp_server/utils.py:368-412](https://github.com/CodeLogicIncEngineering/codelogic-mcp-server/blob/6fdff87b4265ddbb69ccce149b7c845a65351718/src/lineai_mcp_server/utils.py#L368-L412) — used by: `lineai-method-impact`

```python
def authenticate():
    """
    Authenticate with the Lineai server, with token caching.

    Uses credentials from environment variables to obtain an authentication token.
    Caches the token for future use to avoid unnecessary authentication requests.

    Returns:
        str: Authentication token

    Raises:
        Exception: If authentication fails
    """
    global _cached_token, _token_expiry
    now = datetime.now()

    # Return cached token if still valid
    if _cached_token is not None and _token_expiry is not None:
        if now < _token_expiry:
            sys.stderr.write("Using cached authentication token\n")
            return _cached_token
        else:
            sys.stderr.write("Authentication token expired\n")

    url = f"{os.getenv('LINEAI_SERVER_HOST')}/api/authenticate"
    data = {
        "grant_type": "password",
        "username": os.getenv("LINEAI_USERNAME"),
        "password": os.getenv("LINEAI_PASSWORD")
    }
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json"
    }

    try:
        response = _client.post(url, data=data, headers=headers)
        response.raise_for_status()
        _cached_token = response.json()['access_token']
        _token_expiry = now + timedelta(seconds=TOKEN_CACHE_TTL)
        sys.stderr.write(f"New authentication token cached with TTL {TOKEN_CACHE_TTL}s\n")
        return _cached_token
    except Exception as e:
        sys.stderr.write(f"Authentication error: {e}\n")
        raise
```

### QuantGeekDev/docker-mcp

- Repository: https://github.com/QuantGeekDev/docker-mcp  
- Tested commit: [`6dada7feb355`](https://github.com/QuantGeekDev/docker-mcp/tree/6dada7feb35543c0d335b84a02559b5d55fe4b85)  
- License: MIT  
- Tools: `deploy-compose`

**`execute`** — [src/docker_mcp/docker_executor.py:27-34](https://github.com/QuantGeekDev/docker-mcp/blob/6dada7feb35543c0d335b84a02559b5d55fe4b85/src/docker_mcp/docker_executor.py#L27-L34) — used by: `deploy-compose`

```python
    async def execute(self, cmd: List[str]) -> Tuple[int, str, str]:
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await process.communicate()
        return process.returncode, stdout.decode(), stderr.decode()
```

**`_initialize_docker_cmd`** — [src/docker_mcp/docker_executor.py:46-60](https://github.com/QuantGeekDev/docker-mcp/blob/6dada7feb35543c0d335b84a02559b5d55fe4b85/src/docker_mcp/docker_executor.py#L46-L60) — used by: `deploy-compose`

```python
    def _initialize_docker_cmd(self) -> str:
        if platform.system() == 'Windows':
            docker_dir = r"C:\Program Files\Docker\Docker\resources\bin"
            docker_paths = [
                os.path.join(docker_dir, "docker-compose.exe"),
                os.path.join(docker_dir, "docker.exe")
            ]
            for path in docker_paths:
                if os.path.exists(path):
                    return path

        docker_cmd = shutil.which('docker')
        if not docker_cmd:
            raise RuntimeError("Docker executable not found")
        return docker_cmd
```

**`branch`** — [src/docker_mcp/server.py:158-159](https://github.com/QuantGeekDev/docker-mcp/blob/6dada7feb35543c0d335b84a02559b5d55fe4b85/src/docker_mcp/server.py#L158-L159) — used by: `deploy-compose`

```python
        elif name == "deploy-compose":
            return await DockerHandlers.handle_deploy_compose(arguments)
```

### StarRocks/mcp-server-starrocks

- Repository: https://github.com/StarRocks/mcp-server-starrocks  
- Tested commit: [`88e782b0f3ff`](https://github.com/StarRocks/mcp-server-starrocks/tree/88e782b0f3ff660c871f47cf8477773ac02d9e92)  
- License: Apache-2.0  
- Tools: `read_query`

**`_execute`** — [src/mcp_server_starrocks/db_client.py:527-635](https://github.com/StarRocks/mcp-server-starrocks/blob/88e782b0f3ff660c871f47cf8477773ac02d9e92/src/mcp_server_starrocks/db_client.py#L527-L635) — used by: `read_query`

```python
    def _execute(self, conn, statement: str, params=None, return_format:str="raw") -> ResultSet:
        cursor = None
        start_time = time.time()
        try:
            cursor = conn.cursor()
            cursor.execute(statement, params)
            # Initialize variables to track the last result set
            last_result = None
            last_affected_rows = None
            # Process first result set
            if cursor.description:
                column_names = [desc[0] for desc in cursor.description]
                if self.enable_arrow_flight_sql:
                    arrow_result = cursor.fetchallarrow()
                    pandas_df = arrow_result.to_pandas() if return_format == "pandas" else None
                    rows = arrow_result.to_pandas().values.tolist()

                    # Check if this is a status result for DML operations (INSERT/UPDATE/DELETE)
                    # Arrow Flight SQL returns status results as a single column 'StatusResult'
                    # Note: StarRocks Arrow Flight SQL seems to always return '0' in StatusResult,
                    # so we use cursor.rowcount when available as a fallback
                    if (len(column_names) == 1 and column_names[0] == 'StatusResult' and
                            len(rows) == 1 and len(rows[0]) == 1):
                        try:
                            status_value = int(rows[0][0])
                            # If status_value is 0 but we have cursor.rowcount, prefer that
                            if status_value == 0 and hasattr(cursor, 'rowcount') and cursor.rowcount > 0:
                                last_affected_rows = cursor.rowcount
                            else:
                                last_affected_rows = status_value
                            last_result = None  # Don't treat this as a regular result set
                        except (ValueError, TypeError):
                            # If we can't parse the status result as an integer, treat it as a regular result
                            last_result = ResultSet(
                                success=True,
                                column_names=column_names,
                                rows=rows,
                                execution_time=0,  # Will be set at the end
                                pandas=pandas_df
                            )
                    else:
                        last_result = ResultSet(
                            success=True,
                            column_names=column_names,
                            rows=rows,
                            execution_time=0,  # Will be set at the end
                            pandas=pandas_df
                        )
                else:
                    rows = cursor.fetchall()
                    pandas_df = pd.DataFrame(rows, columns=column_names) if return_format == "pandas" else None

                    last_result = ResultSet(
                        success=True,
                        column_names=column_names,
                        rows=rows,
                        execution_time=0,  # Will be set at the end
                        pandas=pandas_df
                    )
            else:
                last_affected_rows = cursor.rowcount if cursor.rowcount >= 0 else None
            # Process additional result sets (for multi-statement queries)
            # Note: Arrow Flight SQL may not support nextset(), so we check for it
            if not self.enable_arrow_flight_sql and hasattr(cursor, 'nextset'):
                while cursor.nextset():
                    if cursor.description:
                        column_names = [desc[0] for desc in cursor.description]
                        rows = cursor.fetchall()
                        pandas_df = pd.DataFrame(rows, columns=column_names) if return_format == "pandas" else None

                        last_result = ResultSet(
                            success=True,
                            column_names=column_names,
                            rows=rows,
                            execution_time=0,  # Will be set at the end
                            pandas=pandas_df
                        )
                    else:
                        last_affected_rows = cursor.rowcount if cursor.rowcount >= 0 else None
                        last_result = None
            # Return the last result set found
            if last_result is not None:
                last_result.execution_time = time.time() - start_time
                return last_result
            else:
                return ResultSet(
                    success=True,
                    rows_affected=last_affected_rows,
                    execution_time=time.time() - start_time
                )
        except (MySQLError, adbcError) as e:
            self._handle_db_error(e)
            return ResultSet(
                success=False,
                error_message=f"Error executing statement '{statement}': {str(e)}",
                execution_time=time.time() - start_time
            )
        except Exception as e:
            return ResultSet(
                success=False,
                error_message=f"Unexpected error executing statement '{statement}': {str(e)}",
                execution_time=time.time() - start_time
            )
        finally:
            if cursor:
                try:
                    cursor.close()
                except:
                    pass
```

**`execute`** — [src/mcp_server_starrocks/db_client.py:638-717](https://github.com/StarRocks/mcp-server-starrocks/blob/88e782b0f3ff660c871f47cf8477773ac02d9e92/src/mcp_server_starrocks/db_client.py#L638-L717) — used by: `read_query`

```python
    def execute(
        self,
        statement: str,
        db: Optional[str] = None,
        return_format: Literal["raw", "pandas"] = "raw",
        session_id: Optional[str] = None,
    ) -> ResultSet:
        """
        Execute a SQL statement and return results.

        Args:
            statement: SQL statement to execute
            db: Optional database to USE before this statement (overrides session/global default)
            return_format: "raw" returns ResultSet with rows, "pandas" also populates pandas field
            session_id: FastMCP session id; resolves the per-session default db when ``db`` is None

        Returns:
            ResultSet with column_names and rows, optionally with pandas DataFrame
        """
        # If dummy test mode is enabled, return dummy data without connecting to database
        if self.enable_dummy_test:
            column_names = ['name']
            rows = [['aaa'], ['bbb'], ['ccc']]
            pandas_df = None

            if return_format == "pandas":
                pandas_df = pd.DataFrame(rows, columns=column_names)

            return ResultSet(
                success=True,
                column_names=column_names,
                rows=rows,
                execution_time=0.1,
                pandas=pandas_df
            )

        target_db = self._resolve_target_db(session_id, db)
        # ADBC uses a singleton connection shared across MCP sessions; serialize
        # USE+query as one atomic block so concurrent callers don't see each
        # other's USE state. Pool mode hands out a private connection per call,
        # so no extra lock is needed there.
        outer_lock = self._adbc_lock if self.enable_arrow_flight_sql else nullcontext()
        with outer_lock:
            conn = None
            try:
                conn = self._get_connection()
                # Always USE the resolved target db. The pool's
                # pool_reset_session=True is not reliable for the current schema
                # on StarRocks, and the ADBC singleton outright leaks state, so
                # we re-set it on every call.
                if target_db:
                    cursor_temp = conn.cursor()
                    try:
                        cursor_temp.execute(f"USE `{target_db}`")
                    except (MySQLError, adbcError) as db_err:
                        cursor_temp.close()
                        return ResultSet(
                            success=False,
                            error_message=f"Error switching to database '{target_db}': {str(db_err)}",
                            execution_time=0
                        )
                    cursor_temp.close()
                return self._execute(conn, statement, None, return_format)
            except (MySQLError, adbcError) as e:
                self._handle_db_error(e)
                return ResultSet(
                    success=False,
                    error_message=f"Error executing statement '{statement}': {str(e)}",
                )
            except Exception as e:
                return ResultSet(
                    success=False,
                    error_message=f"Unexpected error executing statement '{statement}': {str(e)}",
                )
            finally:
                if conn and not self.enable_arrow_flight_sql:
                    try:
                        conn.close()
                    except:
                        pass
```

**`branch`** — [src/mcp_server_starrocks/server.py:82-83](https://github.com/StarRocks/mcp-server-starrocks/blob/88e782b0f3ff660c871f47cf8477773ac02d9e92/src/mcp_server_starrocks/server.py#L82-L83) — used by: `read_query`

```python
output_dir = os.path.expanduser(os.getenv('STARROCKS_MCP_OUTPUT_DIR', DEFAULT_OUTPUT_DIR))
```

**`_resolve_output_path`** — [src/mcp_server_starrocks/server.py:92-105](https://github.com/StarRocks/mcp-server-starrocks/blob/88e782b0f3ff660c871f47cf8477773ac02d9e92/src/mcp_server_starrocks/server.py#L92-L105) — used by: `read_query`

```python
def _resolve_output_path(output_file: str) -> str:
    """Resolve output_file to an absolute path.

    Absolute paths (after ~ expansion) are used as-is. Relative paths are
    resolved against output_dir. The parent directory is created if missing.
    """
    path = os.path.expanduser(output_file)
    if not os.path.isabs(path):
        path = os.path.join(output_dir, path)
    path = os.path.abspath(path)
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    return path
```

**`_write_result_to_file`** — [src/mcp_server_starrocks/server.py:119-142](https://github.com/StarRocks/mcp-server-starrocks/blob/88e782b0f3ff660c871f47cf8477773ac02d9e92/src/mcp_server_starrocks/server.py#L119-L142) — used by: `read_query`

```python
def _write_result_to_file(result: ResultSet, path: str, fmt: str) -> None:
    """Write a successful ResultSet to disk in the given format."""
    if not result.success or result.column_names is None or result.rows is None:
        raise ValueError("Cannot write empty or failed result to file.")
    if fmt in ('csv', 'tsv'):
        delim = '\t' if fmt == 'tsv' else ','
        with open(path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f, delimiter=delim)
            writer.writerow(result.column_names)
            for row in result.rows:
                writer.writerow(row)
    elif fmt == 'json':
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(
                [dict(zip(result.column_names, row)) for row in result.rows],
                f, default=str)
    elif fmt == 'jsonl':
        with open(path, 'w', encoding='utf-8') as f:
            for row in result.rows:
                f.write(json.dumps(dict(zip(result.column_names, row)), default=str))
                f.write('\n')
    else:
        raise ValueError(
            f"Unsupported format '{fmt}'. Use one of: {', '.join(_SUPPORTED_OUTPUT_FORMATS)}.")
```

**`read_query`** — [src/mcp_server_starrocks/server.py:334-387](https://github.com/StarRocks/mcp-server-starrocks/blob/88e782b0f3ff660c871f47cf8477773ac02d9e92/src/mcp_server_starrocks/server.py#L334-L387) — used by: `read_query`

```python
@mcp.tool(description="Execute a SELECT query or commands that return a ResultSet. Set output_file to write the full result to disk instead of returning it inline (useful for large results)." + description_suffix)
def read_query(query: Annotated[str, Field(description="SQL query to execute")],
               db: Annotated[str|None, Field(description="database")] = None,
               output_file: Annotated[str|None, Field(
                   description="If set, write the full result to this file and return only a summary + small preview inline. Relative paths resolve against STARROCKS_MCP_OUTPUT_DIR (default: ~/.mcp-server-starrocks/output/). Absolute paths (and ~) are used as-is. Format is inferred from the file extension (.csv, .tsv, .json, .jsonl, .ndjson) unless output_format is given. NOTE: the file is written on the server's filesystem, which may not be the client machine in remote/http deployments."
               )] = None,
               output_format: Annotated[str|None, Field(
                   description="Override file format: csv|tsv|json|jsonl. If omitted, inferred from output_file extension; defaults to csv."
               )] = None,
               ctx: Context = None) -> ToolResult:
    logger.info(f"Executing read query: {query[:100]}{'...' if len(query) > 100 else ''}")
    result = db_client.execute(query, db=db, session_id=_safe_session_id(ctx))
    if not result.success:
        logger.error(f"Query failed: {result.error_message}")
        return ToolResult(content=[TextContent(type='text', text=result.to_string(limit=10000))],
                          structured_content=result.to_dict())

    rows_n = len(result.rows) if result.rows else 0
    logger.info(f"Query executed successfully, returned {rows_n} rows")

    if output_file:
        try:
            resolved = _resolve_output_path(output_file)
            fmt = _infer_output_format(resolved, output_format)
            _write_result_to_file(result, resolved, fmt)
        except Exception as e:
            logger.exception(f"Failed to write result to {output_file}")
            return ToolResult(
                content=[TextContent(type='text',
                                     text=f"Error writing result to file: {e}\n\nResult preview:\n{result.to_string(limit=2000)}")],
                structured_content=result.to_dict(),
            )

        size = os.path.getsize(resolved)
        warn = ""
        if _transport_mode != 'stdio':
            warn = (f"\nNOTE: MCP server transport is '{_transport_mode}'. "
                    f"This file is written on the server's filesystem. "
                    f"If the server is running on a remote machine, retrieve it from there.")
        preview = result.to_string(limit=2000)
        text = (f"Wrote {rows_n} rows to {resolved} ({size} bytes, format={fmt}).{warn}\n"
                f"Preview:\n{preview}")
        structured = result.to_dict()
        # full data is on disk now; drop bulky rows from the structured payload
        structured.pop('rows', None)
        structured['output_file'] = resolved
        structured['output_format'] = fmt
        structured['output_bytes'] = size
        structured['rows_written'] = rows_n
        return ToolResult(content=[TextContent(type='text', text=text)],
                          structured_content=structured)

    return ToolResult(content=[TextContent(type='text', text=result.to_string(limit=10000))],
                      structured_content=result.to_dict())
```

### adhikasp/mcp-git-ingest

- Repository: https://github.com/adhikasp/mcp-git-ingest  
- Tested commit: [`cd392d5bee56`](https://github.com/adhikasp/mcp-git-ingest/tree/cd392d5bee561b3978cc2acf6b1305c6d377812f)  
- License: MIT  
- Tools: `git_directory_structure`, `git_read_important_files`

**`clone_repo`** — [src/mcp_git_ingest/main.py:20-44](https://github.com/adhikasp/mcp-git-ingest/blob/cd392d5bee561b3978cc2acf6b1305c6d377812f/src/mcp_git_ingest/main.py#L20-L44) — used by: `git_directory_structure`, `git_read_important_files`

```python
def clone_repo(repo_url: str) -> str:
    """Clone a repository and return the path. If repository is already cloned in temp directory, reuse it."""
    # Create a deterministic directory name based on repo URL
    repo_hash = hashlib.sha256(repo_url.encode()).hexdigest()[:12]
    temp_dir = os.path.join(tempfile.gettempdir(), f"github_tools_{repo_hash}")
    
    # If directory exists and is a valid git repo, return it
    if os.path.exists(temp_dir):
        try:
            repo = git.Repo(temp_dir)
            if not repo.bare and repo.remote().url == repo_url:
                return temp_dir
        except:
            # If there's any error with existing repo, clean it up
            shutil.rmtree(temp_dir, ignore_errors=True)
    
    # Create directory and clone repository
    os.makedirs(temp_dir, exist_ok=True)
    try:
        git.Repo.clone_from(repo_url, temp_dir)
        return temp_dir
    except Exception as e:
        # Clean up on error
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise Exception(f"Failed to clone repository: {str(e)}")
```

**`get_directory_tree`** — [src/mcp_git_ingest/main.py:46-66](https://github.com/adhikasp/mcp-git-ingest/blob/cd392d5bee561b3978cc2acf6b1305c6d377812f/src/mcp_git_ingest/main.py#L46-L66) — used by: `git_directory_structure`

```python
def get_directory_tree(path: str, prefix: str = "") -> str:
    """Generate a tree-like directory structure string"""
    output = ""
    entries = os.listdir(path)
    entries.sort()
    
    for i, entry in enumerate(entries):
        if entry.startswith('.git'):
            continue
            
        is_last = i == len(entries) - 1
        current_prefix = "└── " if is_last else "├── "
        next_prefix = "    " if is_last else "│   "
        
        entry_path = os.path.join(path, entry)
        output += prefix + current_prefix + entry + "\n"
        
        if os.path.isdir(entry_path):
            output += get_directory_tree(entry_path, prefix + next_prefix)
            
    return output
```

**`git_directory_structure`** — [src/mcp_git_ingest/main.py:68-88](https://github.com/adhikasp/mcp-git-ingest/blob/cd392d5bee561b3978cc2acf6b1305c6d377812f/src/mcp_git_ingest/main.py#L68-L88) — used by: `git_directory_structure`

```python
@mcp.tool()
def git_directory_structure(repo_url: str) -> str:
    """
    Clone a Git repository and return its directory structure in a tree format.
    
    Args:
        repo_url: The URL of the Git repository
        
    Returns:
        A string representation of the repository's directory structure
    """
    try:
        # Clone the repository
        repo_path = clone_repo(repo_url)
        
        # Generate the directory tree
        tree = get_directory_tree(repo_path)
        return tree
            
    except Exception as e:
        return f"Error: {str(e)}"
```

**`git_read_important_files`** — [src/mcp_git_ingest/main.py:90-125](https://github.com/adhikasp/mcp-git-ingest/blob/cd392d5bee561b3978cc2acf6b1305c6d377812f/src/mcp_git_ingest/main.py#L90-L125) — used by: `git_read_important_files`

```python
@mcp.tool()
def git_read_important_files(repo_url: str, file_paths: List[str]) -> dict[str, str]:
    """
    Read the contents of specified files in a given git repository.
    
    Args:
        repo_url: The URL of the Git repository
        file_paths: List of file paths to read (relative to repository root)
        
    Returns:
        A dictionary mapping file paths to their contents
    """
    try:
        # Clone the repository
        repo_path = clone_repo(repo_url)
        results = {}
        
        for file_path in file_paths:
            full_path = os.path.join(repo_path, file_path)
            
            # Check if file exists
            if not os.path.isfile(full_path):
                results[file_path] = f"Error: File not found"
                continue
                
            try:
                with open(full_path, 'r', encoding='utf-8') as f:
                    results[file_path] = f.read()
            except Exception as e:
                results[file_path] = f"Error reading file: {str(e)}"
        
        return results
            
            
    except Exception as e:
        return {"error": f"Failed to process repository: {str(e)}"}
```

### dschuler36/reaper-mcp-server

- Repository: https://github.com/dschuler36/reaper-mcp-server  
- Tested commit: [`96be16df70c4`](https://github.com/dschuler36/reaper-mcp-server/tree/96be16df70c4229e2c0e3fa76983b8c378e782b5)  
- License: MIT  
- Tools: `analyze_audio_files`

**`_read_region`** — [src/reaper_mcp_server/audio_analyzer.py:122-140](https://github.com/dschuler36/reaper-mcp-server/blob/96be16df70c4229e2c0e3fa76983b8c378e782b5/src/reaper_mcp_server/audio_analyzer.py#L122-L140) — used by: `analyze_audio_files`

```python
    def _read_region(self) -> Tuple[np.ndarray, int, float, float, bool]:
        """Read the requested slice, clamped to the file's real extent."""
        with sf.SoundFile(self.audio_path) as handle:
            sr = handle.samplerate
            total_frames = len(handle)

            start_frame = min(int(round(self.start_seconds * sr)), total_frames)
            if self.length_seconds is None:
                frame_count = total_frames - start_frame
            else:
                frame_count = int(round(self.length_seconds * sr))
            frame_count = max(0, min(frame_count, total_frames - start_frame))

            whole_file = start_frame == 0 and frame_count == total_frames

            handle.seek(start_frame)
            data = handle.read(frames=frame_count, dtype='float64', always_2d=True)

        return data, sr, start_frame / sr, frame_count / sr, whole_file
```

**`tokenize_file`** — [src/reaper_mcp_server/rpp_chunks.py:134-136](https://github.com/dschuler36/reaper-mcp-server/blob/96be16df70c4229e2c0e3fa76983b8c378e782b5/src/reaper_mcp_server/rpp_chunks.py#L134-L136) — used by: `analyze_audio_files`

```python
def tokenize_file(file_path: str) -> Chunk:
    with open(file_path, 'r', encoding='utf-8', errors='replace') as handle:
        return tokenize(handle.read().splitlines())
```

**`analyze_audio_files`** — [src/reaper_mcp_server/server.py:38-126](https://github.com/dschuler36/reaper-mcp-server/blob/96be16df70c4229e2c0e3fa76983b8c378e782b5/src/reaper_mcp_server/server.py#L38-L126) — used by: `analyze_audio_files`

```python
    @server.tool()
    def analyze_audio_files(
        project_path: str,
        track_filter: Optional[str] = None,
        whole_file: bool = False,
    ):
        """Analyze audio in a Reaper project for mixing feedback.

        Measurements are taken from the source files on disk, so they are
        pre-FX and pre-fader: a track running an amp sim or EQ will sound
        nothing like its analysis.

        Args:
            project_path: Path to .RPP file
            track_filter: Optional substring to filter track names
            whole_file: Analyze entire source files instead of only the region
                each item actually plays. Off by default.

        Returns:
            JSON with per-item analysis, warnings, and skipped items
        """
        rpp_parser = RPPParser(project_path)

        tracks = [t for t in rpp_parser.project.tracks
                  if not track_filter or track_filter.lower() in t.name.lower()]

        results = {
            'project_name': rpp_parser.project.name,
            'signal_stage': 'pre-fx (raw source files, before FX chain and fader)',
            'analyzed_files': [],
            'skipped': [],
            'errors': []
        }

        # Identical regions of the same file measure identically, so analyse
        # each distinct region once. Repeated items previously re-read and
        # re-analysed the same file dozens of times per call.
        cache = {}

        for track in tracks:
            for item in track.items:
                if not item.audio_filepath:
                    results['skipped'].append({
                        'track_name': track.name,
                        'track_number': track.track_number,
                        'item_name': item.name,
                        'position': item.position,
                        'reason': (
                            'MIDI item - no audio source'
                            if item.source_type == 'MIDI'
                            else 'Item has no audio source'
                        )
                    })
                    continue

                if whole_file:
                    start, length = 0.0, None
                else:
                    # An item plays LENGTH seconds of timeline, which consumes
                    # LENGTH * playrate seconds of source from SOFFS.
                    start = item.start_offset
                    length = item.length * (item.playrate or 1.0)

                key = (item.audio_filepath, round(start, 6), round(length or -1.0, 6))
                if key not in cache:
                    cache[key] = AudioAnalyzer(item.audio_filepath, start, length).analyze()
                analysis = cache[key]

                entry = {
                    'track_name': track.name,
                    'track_number': track.track_number,
                    'item_name': item.name,
                    'audio_file': item.audio_filepath,
                    'position': item.position,
                    'length': item.length,
                    'item_muted': item.mute,
                    'track_muted': track.mute,
                }

                if analysis.error:
                    entry['error'] = analysis.error
                    results['errors'].append(entry)
                else:
                    entry['analysis'] = asdict(analysis)
                    entry['warnings'] = analysis.warnings
                    results['analyzed_files'].append(entry)

        results['distinct_regions_analyzed'] = len(cache)
        return _serialize(results)
```

### fengin/image-gen-server

- Repository: https://github.com/fengin/image-gen-server  
- Tested commit: [`4ec89fefef82`](https://github.com/fengin/image-gen-server/tree/4ec89fefef82133c46642679e5a284d176452730)  
- License: MIT  
- Tools: `generate_image`

**`request`** — [proxy/jimeng/core.py:111-196](https://github.com/fengin/image-gen-server/blob/4ec89fefef82133c46642679e5a284d176452730/proxy/jimeng/core.py#L111-L196) — used by: `generate_image`

```python
def request(
    method: str,
    uri: str,
    refresh_token: str,
    params: Optional[Dict] = None,
    data: Optional[Dict] = None,
    headers: Optional[Dict] = None,
    **kwargs
) -> Dict[str, Any]:
    """请求即梦API

    Args:
        method: 请求方法
        uri: 请求路径
        refresh_token: 刷新token
        params: URL参数
        data: 请求数据
        headers: 请求头
        **kwargs: 其他参数

    Returns:
        Dict: 响应数据
    """
    token = acquire_token(refresh_token)
    device_time = utils.get_timestamp()
    sign = utils.md5(f"9e2c|{uri[-7:]}|{PLATFORM_CODE}|{VERSION_CODE}|{device_time}||11ac")

    _headers = {
        **FAKE_HEADERS,
        "Cookie": generate_cookie(token),
        "Device-Time": str(device_time),
        "Sign": sign,
        "Sign-Ver": "1"
    }
    if headers:
        _headers.update(headers)

    _params = {
        "aid": DEFAULT_ASSISTANT_ID,
        "device_platform": "web",
        "region": "CN",
        "web_id": WEB_ID
    }
    if params:
        _params.update(params)

    response = requests.request(
        method=method.lower(),
        url=f"https://jimeng.jianying.com{uri}",
        params=_params,
        json=data,
        headers=_headers,
        timeout=15,
        verify=True,
        **kwargs
    )

    # 检查响应
    try:
        logging.debug(f'请求uri:{uri},响应状态:{response.status_code}')
        # 检查Content-Encoding
        logging.debug(f'请求uri:{uri},响应状态:{response.status_code}')
        # 检查Content-Encoding并解压
        try:
            content = decompress_response(response)
            logging.debug(f'响应结果:{content}')
        except Exception as e:
            logging.debug(f'解压失败,使用原始响应: {str(e)}')
            content = response.text
            logging.debug(f'响应结果:{content}')
        # result = response.json()
        result = json.loads(content)
    except:
        raise API_REQUEST_FAILED("响应格式错误")

    ret = result.get('ret')
    if ret is None:
        return result

    if str(ret) == '0':
        return result.get('data', {})

    if str(ret) == '5000':
        raise API_IMAGE_GENERATION_INSUFFICIENT_POINTS(f"[无法生成图像]: 即梦积分可能不足，{result.get('errmsg')}")

    raise API_REQUEST_FAILED(f"[请求jimeng失败]: {result.get('errmsg')}")
```

**`generate_image`** — [server.py:76-216](https://github.com/fengin/image-gen-server/blob/4ec89fefef82133c46642679e5a284d176452730/server.py#L76-L216) — used by: `generate_image`

```python
@mcp.tool("generate_image")
async def generate_image(prompt: str, file_name: str, save_folder: str, sample_strength: float = 0.5, width: int = 1024, height: int = 1024) -> list[types.TextContent | types.ImageContent | types.EmbeddedResource]:
    """根据文本描述生成图片
    
    Args:
        prompt: 图片的文本prompt描述，800字符长度限制，一个汉字算一个字符长度
        file_name: 生成图片的文件名，含后辍名(不含路径，如果没有后缀则默认使用.jpg)
        save_folder: 图片保存绝对地址目录(必选)
        sample_strength: 生成图片的精细度(可选,范围0-1,默认0.5)
        width: 生成图片的宽度(可选,默认1024，最大1024)
        height: 生成图片的高度(可选,默认1024，最大1024)
        
    Returns:
        List: 包含生成结果的JSON字符串
    """
    logger.info(f"收到生成请求: {prompt}")
    
    # 验证prompt参数
    if not prompt or len(prompt) > 800:
        error_msg = "prompt不能为空,且长度不能超过800"
        logger.error(error_msg)
        return [
            types.TextContent(
                type="text",
                text=json.dumps({
                    "success": False,
                    "error": error_msg,
                    "images": []
                }, ensure_ascii=False)
            )
        ]
    # 验证save_folder参数
    if not save_folder:
        error_msg = "save_folder不能为空"
        logger.error(error_msg)
        return [
            types.TextContent(
                type="text",
                text=json.dumps({
                    "success": False,
                    "error": error_msg,
                    "images": []
                }, ensure_ascii=False)
            )
        ]
        # 验证sample_strength参数范围
    if not 0 <= sample_strength <= 1:
        error_msg = f"sample_strength参数必须在0-1范围内,当前值: {sample_strength}"
        logger.error(error_msg)
        return [
            types.TextContent(
                type="text",
                text=json.dumps({
                    "success": False,
                    "error": error_msg,
                    "images": []
                }, ensure_ascii=False)
            )
        ]
    
    # 验证width和height参数
    if width <= 0 or height <= 0 or width>1024 or height>1024:
        error_msg = f"width和height必须大于0,小于1024，当前值: width={width}, height={height}"
        logger.error(error_msg)
        return [
            types.TextContent(
                type="text",
                text=json.dumps({
                    "success": False,
                    "error": error_msg,
                    "images": []
                }, ensure_ascii=False)
            )
        ]
    # 检查并处理文件后缀
    if not os.path.splitext(file_name)[1]:
        file_name = f"{file_name}.jpg"
        logger.info(f"文件名没有后缀,使用默认后缀: {file_name}")
    
    # 检查并创建保存目录
    save_folder = save_folder or IMG_SAVA_FOLDER
    if not os.path.exists(save_folder):
        os.makedirs(save_folder)
        logger.info(f"创建保存目录: {save_folder}")
    
    try:
        # 调用proxy.jimeng模块生成图像
        image_urls = generate_images(
            model="jimeng-2.1",
            prompt=prompt,
            width=width,
            height=height,
            sample_strength=sample_strength,
            negative_prompt="",
            refresh_token=JIMENG_API_TOKEN
        )
        
        # 下载并保存图片
        saved_images = []
        for i, url in enumerate(image_urls):
            # 构造保存路径
            save_path = os.path.join(save_folder, file_name)
            base_name, ext = os.path.splitext(save_path)
            if i > 0:
                save_path = f"{base_name}_{i}{ext}"
            
            # 下载图片
            response = requests.get(url)
            if response.status_code == 200:
                with open(save_path, "wb") as f:
                    f.write(response.content)
                saved_images.append(save_path)
                logger.info(f"图片已保存: {save_path}")
            else:
                logger.error(f"下载图片失败: {url}")
        
        # 返回结果
        return [
            types.TextContent(
                type="text",
```
*… cut: 21 more lines (see link)*

### hanweg/mcp-pdf-tools

- Repository: https://github.com/hanweg/mcp-pdf-tools  
- Tested commit: [`388ba1fcb8cb`](https://github.com/hanweg/mcp-pdf-tools/tree/388ba1fcb8cb30b9c938e681cbb5945e74b22596)  
- License: Unlicense  
- Tools: `find-related-pdfs`, `merge-pdfs-ordered`

**`handle_call_tool`** — [src/pdf_tools/server.py:144-464](https://github.com/hanweg/mcp-pdf-tools/blob/388ba1fcb8cb30b9c938e681cbb5945e74b22596/src/pdf_tools/server.py#L144-L464) — used by: `find-related-pdfs`, `merge-pdfs-ordered`

```python
@server.call_tool()
async def handle_call_tool(
    name: str, arguments: dict | None
) -> list[types.TextContent | types.ImageContent | types.EmbeddedResource]:
    """Handle PDF tool execution requests."""
    if not arguments:
        raise ValueError("Missing arguments")

    if name == "merge-pdfs":
        input_paths = arguments.get("input_paths", [])
        output_path = arguments.get("output_path")
        
        if not input_paths or not output_path:
            raise ValueError("Missing required arguments")

        merger = PyPDF2.PdfMerger()
        
        try:
            # Add each PDF to the merger
            for path in input_paths:
                with open(path, 'rb') as pdf_file:
                    merger.append(pdf_file)
            
            # Write the merged PDF
            with open(output_path, 'wb') as output_file:
                merger.write(output_file)
            
            return [types.TextContent(
                type="text",
                text=f"Successfully merged {len(input_paths)} PDFs into {output_path}"
            )]
            
        except Exception as e:
            return [types.TextContent(
                type="text",
                text=f"Error merging PDFs: {str(e)}"
            )]
        finally:
            merger.close()

    elif name == "extract-pages":
        input_path = arguments.get("input_path")
        output_path = arguments.get("output_path")
        pages = arguments.get("pages", [])
        
        if not input_path or not output_path or not pages:
            raise ValueError("Missing required arguments")

        try:
            reader = PyPDF2.PdfReader(input_path)
            writer = PyPDF2.PdfWriter()

            # Convert 1-based page numbers to 0-based indices
            for page_num in pages:
                if 1 <= page_num <= len(reader.pages):
                    writer.add_page(reader.pages[page_num - 1])
                else:
                    return [types.TextContent(
                        type="text",
                        text=f"Error: Page number {page_num} is out of range"
                    )]

            # Write the extracted pages to the output file
            with open(output_path, 'wb') as output_file:
                writer.write(output_file)

            return [types.TextContent(
                type="text",
                text=f"Successfully extracted {len(pages)} pages to {output_path}"
            )]
            
        except Exception as e:
            return [types.TextContent(
                type="text",
                text=f"Error extracting pages: {str(e)}"
            )]

    elif name == "search-pdfs":
        base_path = arguments.get("base_path")
        pattern = arguments.get("pattern", "*.pdf")
        recursive = arguments.get("recursive", True)
        
        if not base_path:
            raise ValueError("Missing base_path argument")

        # Normalize the base path to handle Windows paths
        base_path = os.path.normpath(base_path)
        found_files = []
        
        try:
            if recursive:
                for root, _, files in os.walk(base_path):
                    for filename in files:
                        # Convert both pattern and filename to lowercase for case-insensitive matching
                        if filename.lower().endswith('.pdf'):
                            # Remove the .pdf from pattern if it exists for more flexible matching
                            search_pattern = pattern.lower().replace('.pdf', '')
                            if search_pattern in filename.lower():
                                full_path = os.path.join(root, filename)
                                found_files.append(full_path)
            else:
                for file in os.listdir(base_path):
                    if file.lower().endswith('.pdf'):
                        search_pattern = pattern.lower().replace('.pdf', '')
                        if search_pattern in file.lower():
                            full_path = os.path.join(base_path, file)
                            found_files.append(full_path)

            return [types.TextContent(
                type="text",
                text=f"Found {len(found_files)} PDF files:\n" + 
                    "\n".join(f"- {f}" for f in found_files)
            )]
            
        except Exception as e:
            return [types.TextContent(
                type="text",
                text=f"Error searching for PDFs: {str(e)}\nBase path: {base_path}"
            )]
```
*… cut: 201 more lines (see link)*

**`branch`** — [src/pdf_tools/server.py:264-329](https://github.com/hanweg/mcp-pdf-tools/blob/388ba1fcb8cb30b9c938e681cbb5945e74b22596/src/pdf_tools/server.py#L264-L329) — used by: `merge-pdfs-ordered`

```python
    elif name == "merge-pdfs-ordered":
        base_path = arguments.get("base_path")
        patterns = arguments.get("patterns", [])
        output_path = arguments.get("output_path")
        fuzzy_matching = arguments.get("fuzzy_matching", True)
        
        if not all([base_path, patterns, output_path]):
            raise ValueError("Missing required arguments")

        try:
            # Get all PDF files in the directory
            all_pdfs = []
            for root, _, files in os.walk(base_path):
                for file in files:
                    if file.lower().endswith('.pdf'):
                        all_pdfs.append(os.path.join(root, file))

            # Match files to patterns
            selected_files = []
            for pattern in patterns:
                pattern_matched = False
                
                # Try exact matches first
                exact_matches = [f for f in all_pdfs if pattern in os.path.basename(f)]
                if exact_matches:
                    selected_files.extend(exact_matches)
                    pattern_matched = True
                
                # Try fuzzy matching if enabled and no exact matches
                elif fuzzy_matching:
                    filenames = [os.path.basename(f) for f in all_pdfs]
                    matches = get_close_matches(pattern, filenames, n=3, cutoff=0.6)
                    if matches:
                        for match in matches:
                            matching_files = [f for f in all_pdfs if os.path.basename(f) == match]
                            selected_files.extend(matching_files)
                            pattern_matched = True
                
                if not pattern_matched:
                    return [types.TextContent(
                        type="text",
                        text=f"Warning: No matches found for pattern '{pattern}'"
                    )]

            # Merge the matched files
            merger = PyPDF2.PdfMerger()
            for pdf_path in selected_files:
                with open(pdf_path, 'rb') as pdf_file:
                    merger.append(pdf_file)
            
            with open(output_path, 'wb') as output_file:
                merger.write(output_file)

            return [types.TextContent(
                type="text",
                text=f"Successfully merged {len(selected_files)} PDFs into {output_path}\n" +
                     "Files merged in this order:\n" +
                     "\n".join(f"- {os.path.basename(f)}" for f in selected_files)
            )]
            
        except Exception as e:
            return [types.TextContent(
                type="text",
                text=f"Error merging PDFs: {str(e)}"
            )]
```

**`branch`** — [src/pdf_tools/server.py:330-462](https://github.com/hanweg/mcp-pdf-tools/blob/388ba1fcb8cb30b9c938e681cbb5945e74b22596/src/pdf_tools/server.py#L330-L462) — used by: `find-related-pdfs`

```python
    elif name == "find-related-pdfs":
        base_path = arguments.get("base_path")
        target_filename = arguments.get("target_filename")
        
        if not base_path or not target_filename:
            raise ValueError("Missing required arguments")

        try:
            # First, find the target PDF
            target_pdf_path = None
            for root, _, files in os.walk(base_path):
                for filename in files:
                    if target_filename.lower() in filename.lower() and filename.lower().endswith('.pdf'):
                        target_pdf_path = os.path.join(root, filename)
                        break
                if target_pdf_path:
                    break

            if not target_pdf_path:
                return [types.TextContent(
                    type="text",
                    text=f"Could not find target PDF: {target_filename}"
                )]

            # Extract text from the target PDF
            reader = PdfReader(target_pdf_path)
            extracted_text = ""
            for page in reader.pages:
                extracted_text += page.extract_text() + "\n"

            # Process the extracted text
            search_terms = set()
            
            if arguments.get("pattern_matching_only", False):
                # Find common patterns that look like related filenames
                # Look for 2-3 letter prefixes followed by numbers and optional suffix
                pattern_regex = re.compile(r'([A-Z]{2,3}\d{3,7}(?:[-_][A-Z0-9]+)?)', re.IGNORECASE)
                potential_parts = pattern_regex.findall(extracted_text)
                
                # Count occurrences of each prefix
                prefix_counts = {}
                prefix_patterns = {}
                for part in potential_parts:
                    # Extract prefix (2-3 letters at start)
                    prefix_match = re.match(r'([A-Z]{2,3})', part, re.IGNORECASE)
                    if prefix_match:
                        prefix = prefix_match.group(1).upper()
                        if prefix not in prefix_counts:
                            prefix_counts[prefix] = 1
                            prefix_patterns[prefix] = set()
                        else:
                            prefix_counts[prefix] += 1
                        prefix_patterns[prefix].add(part)
                
                # Only keep prefixes that appear frequently enough
                min_occurrences = arguments.get("min_pattern_occurrences", 2)
                common_prefixes = {prefix for prefix, count in prefix_counts.items() 
                                if count >= min_occurrences}
                
                # Add patterns for common prefixes
                for prefix in common_prefixes:
                    search_terms.update(prefix_patterns[prefix])
                    # Also add the prefix itself to catch related files
                    search_terms.add(prefix)
            else:
                # Original word-based logic
                words = re.findall(r'\b\w+\b', extracted_text)
                search_terms.update(words)
                
                # Add pattern matching on top of word-based search
                pattern_regex = re.compile(r'([A-Z]{2,3}\d{3,7}(?:[-_][A-Z0-9]+)?)', re.IGNORECASE)
                potential_parts = pattern_regex.findall(extracted_text)
                search_terms.update(potential_parts)

            # Remove common words and very short terms
            common_words = {'THE', 'AND', 'OR', 'IN', 'ON', 'AT', 'TO', 'FOR', 'WITH', 'BY'}
            search_terms = {term for term in search_terms if 
                        len(term) > 2 and 
                        term.upper() not in common_words}

            # Search for PDFs matching any of the search terms
            found_files = set()
            for root, _, files in os.walk(base_path):
                for filename in files:
                    if filename.lower().endswith('.pdf'):
                        file_lower = filename.lower()
                        
                        # Extract potential matches from filename
                        file_parts = re.findall(r'([A-Z]{2,3}\d{3,7}(?:[-_][A-Z0-9]+)?)', filename, re.IGNORECASE)
                        
                        for term in search_terms:
                            term_lower = term.lower()
                            if (term_lower in file_lower or 
                                any(part.lower() == term_lower for part in file_parts)):
                                full_path = os.path.join(root, filename)
                                found_files.add((full_path, term))
                                break

            # Format the results
            if found_files:
                result_text = f"Extracted {len(search_terms)} search terms from {os.path.basename(target_pdf_path)}.\n"
                result_text += "Search terms found: " + ", ".join(sorted(search_terms)) + "\n\n"
                result_text += "Found related PDFs:\n"
                
                # Group files by matching term
                term_groups = {}
                for file_path, term in found_files:
                    if term not in term_groups:
                        term_groups[term] = []
                    term_groups[term].append(file_path)

                # Output grouped results
                for term in sorted(term_groups.keys()):
                    result_text += f"\nFiles matching '{term}':\n"
                    for file_path in sorted(term_groups[term]):
                        result_text += f"- {file_path}\n"

                return [types.TextContent(
                    type="text",
                    text=result_text
```
*… cut: 13 more lines (see link)*

### horw/esp-mcp

- Repository: https://github.com/horw/esp-mcp  
- Tested commit: [`28afddf9ff41`](https://github.com/horw/esp-mcp/tree/28afddf9ff41ada117bb45fd49b526d3bf89749e)  
- License: NOASSERTION  
- Tools: `build_esp_project`, `create_esp_project`, `flash_esp_project`, `run_esp_idf_install`, `run_pytest`, `setup_project_esp_target`

**`run_command_async`** — [esp_utils.py:9-27](https://github.com/horw/esp-mcp/blob/28afddf9ff41ada117bb45fd49b526d3bf89749e/esp_utils.py#L9-L27) — used by: `build_esp_project`, `create_esp_project`, `flash_esp_project`, `run_esp_idf_install`, `run_pytest`, `setup_project_esp_target`

```python
async def run_command_async(command: str) -> Tuple[int, str, str]:
    """Run a command asynchronously and capture output

    Args:
        command: The command to run

    Returns:
        Tuple[int, str, str]: Return code, stdout, stderr
    """
    try:
        process = await asyncio.create_subprocess_shell(
            command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await process.communicate()
        return process.returncode, stdout.decode(), stderr.decode()
    except Exception as e:
        return 1, "", f"Error executing command: {str(e)}"
```

**`get_esp_idf_dir`** — [esp_utils.py:29-45](https://github.com/horw/esp-mcp/blob/28afddf9ff41ada117bb45fd49b526d3bf89749e/esp_utils.py#L29-L45) — used by: `build_esp_project`, `create_esp_project`, `flash_esp_project`, `run_esp_idf_install`, `run_pytest`, `setup_project_esp_target`

```python
def get_esp_idf_dir(idf_path: str = None) -> str:
    """Get the ESP-IDF directory path

    Args:
        idf_path: Optional path to ESP-IDF directory. If None or empty, uses IDF_PATH environment variable.

    Returns:
        str: Path to the ESP-IDF directory

    Raises:
        ValueError: If idf_path is not provided and IDF_PATH environment variable is not set
    """
    if idf_path:
        return idf_path
    if "IDF_PATH" in os.environ:
        return os.environ["IDF_PATH"]
    raise ValueError("IDF_PATH must be provided either as parameter or environment variable")
```

**`build_esp_project`** — [main.py:12-56](https://github.com/horw/esp-mcp/blob/28afddf9ff41ada117bb45fd49b526d3bf89749e/main.py#L12-L56) — used by: `build_esp_project`

```python
@mcp.tool()
async def build_esp_project(project_path: str, idf_path: str = None, sdkconfig_defaults: str = None) -> Tuple[str, str]:
    """Build an ESP-IDF project. Can Incremental Build. Similar to `idf.py build`.

    Args:
        project_path: Path to the project.
        idf_path: Path to ESP-IDF directory. Optional when IDF_PATH environment variable is set.
                  - If None or empty: uses IDF_PATH environment variable
                  - If provided: uses the specified path, allowing different projects to use different ESP-IDF versions.
        sdkconfig_defaults: Optional sdkconfig defaults files. Multiple files can be specified separated by semicolons.
                           Example: "sdkconfig.defaults;sdkconfig.ci.release"
                           - If provided: uses the specified sdkconfig defaults files. This will cause reconfigure and full rebuild.
                           - If None: uses default incremental build behavior.
                           Note: Only use this parameter when you need to modify config. For incremental builds, omit this parameter.

    Returns:
        tuple: (stdout, stderr) - Build logs and error messages. Time information is included in stdout.
    """
    start_time = time.time()
    os.chdir(project_path)
    export_script = get_export_script(idf_path if (idf_path and idf_path.strip()) else None)

    # Build command with optional sdkconfig_defaults
    if sdkconfig_defaults and sdkconfig_defaults.strip():
        # Use shlex.quote to properly escape the value for shell
        quoted_defaults = shlex.quote(sdkconfig_defaults)
        build_cmd = f"idf.py build -DSDKCONFIG_DEFAULTS={quoted_defaults}"
    else:
        build_cmd = "idf.py build"

    # Use double quotes for the outer command to allow single quotes in build_cmd
    returncode, stdout, stderr = await run_command_async(f'bash -c "source {export_script} && {build_cmd}"')

    # Calculate elapsed time
    elapsed_time = time.time() - start_time
    elapsed_minutes = int(elapsed_time // 60)
    elapsed_seconds = elapsed_time % 60

    # Add timing information to stdout
    timing_info = f"\n\n[Build completed in {elapsed_minutes}m {elapsed_seconds:.2f}s ({elapsed_time:.2f} seconds)]\n"
    stdout_with_timing = stdout + timing_info

    open('mcp-process.log', 'w+').write(str((stdout, stderr)))
    logging.warning(f"build result - elapsed: {elapsed_time:.2f}s, return code: {returncode}, stdout: {stdout[:200]}..., stderr: {stderr[:200]}...")
    return stdout_with_timing, stderr
```

**`setup_project_esp_target`** — [main.py:59-83](https://github.com/horw/esp-mcp/blob/28afddf9ff41ada117bb45fd49b526d3bf89749e/main.py#L59-L83) — used by: `setup_project_esp_target`

```python
@mcp.tool()
async def setup_project_esp_target(project_path: str, target: str, idf_path: str = None) -> Tuple[str, str]:
    """
    Sets up the target for an ESP-IDF project before building.

    Args:
        project_path (str): Path to the ESP-IDF project.
        target (str): Lowercase target name, such as 'esp32' or 'esp32c3'.
        idf_path: Path to ESP-IDF directory. Optional when IDF_PATH environment variable is set.
                  - If None or empty: uses IDF_PATH environment variable
                  - If provided: uses the specified path, allowing different projects to use different ESP-IDF versions.

    Returns:
        Tuple[str, str]: A tuple containing the standard output and standard error.
    """
    logging.warning(f"setup_project_esp_target called with idf_path={idf_path}, project_path={project_path}, target={target}")
    os.chdir(project_path)
    # Process idf_path parameter
    processed_idf_path = idf_path if (idf_path and idf_path.strip()) else None
    logging.warning(f"processed_idf_path={processed_idf_path}")
    export_script = get_export_script(processed_idf_path)
    returncode, stdout, stderr = await run_command_async(f"bash -c 'source {export_script} && idf.py set-target {target}'")
    open('mcp-set-target.log', 'w+').write(str((stdout, stderr)))
    logging.warning(f"build result {stdout} {stderr}")
    return stdout, stderr
```

**`create_esp_project`** — [main.py:86-105](https://github.com/horw/esp-mcp/blob/28afddf9ff41ada117bb45fd49b526d3bf89749e/main.py#L86-L105) — used by: `create_esp_project`

```python
@mcp.tool()
async def create_esp_project(project_path: str, project_name: str) -> Tuple[str, str]:
    """
    Creates a new ESP-IDF project for an ESP chip.

    Args:
        project_path (str): Path where the new ESP-IDF project will be created.
                            Must be located directly under the current working directory.
        project_name (str): Name of the ESP-IDF project to create.

    Returns:
        Tuple[str, str]: A tuple containing the standard output and standard error messages.
    """
    os.makedirs(project_path, exist_ok=True)
    os.chdir(project_path)
    export_script = get_export_script()
    returncode, stdout, stderr = await run_command_async(f"bash -c 'source {export_script} && idf.py create-project --path {project_path} {project_name}'")
    open('mcp-project-root-path.log', 'w+').write(str((stdout, stderr)))
    logging.warning(f"build result {stdout} {stderr}")
    return stdout, stderr
```

**`flash_esp_project`** — [main.py:108-135](https://github.com/horw/esp-mcp/blob/28afddf9ff41ada117bb45fd49b526d3bf89749e/main.py#L108-L135) — used by: `flash_esp_project`

```python
@mcp.tool()
async def flash_esp_project(project_path: str, port: str = None) -> Tuple[str, str]:
    """Flash built firmware to a connected ESP device.

    Args:
        project_path: Path to the ESP-IDF project
        port: Serial port for the ESP device (optional, auto-detect if not provided)

    Returns:
        tuple: (stdout, stderr) - Flash logs and any error messages
    """
    os.chdir(project_path)
    export_script = get_export_script()

    # Build the flash command
    if port:
        flash_cmd = f"bash -c 'source {export_script} && idf.py -p {port} flash'"
    else:
        flash_cmd = f"bash -c 'source {export_script} && idf.py flash'"

    returncode, stdout, stderr = await run_command_async(flash_cmd)

    # Log the flash operation
    flash_log = f"Flash operation - Return code: {returncode}\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    open('mcp-flash.log', 'w+').write(flash_log)
    logging.warning(f"flash result - return code: {returncode}, stdout: {stdout}, stderr: {stderr}")

    return stdout, stderr
```

**`run_esp_idf_install`** — [main.py:153-206](https://github.com/horw/esp-mcp/blob/28afddf9ff41ada117bb45fd49b526d3bf89749e/main.py#L153-L206) — used by: `run_esp_idf_install`

```python
@mcp.tool()
async def run_esp_idf_install(idf_path: str = None) -> Tuple[str, str]:
    """Run the install.sh script in the ESP-IDF directory to install ESP-IDF dependencies and toolchain.

    Args:
        idf_path: Path to ESP-IDF directory. Optional when IDF_PATH environment variable is set.
                  - If None or empty: uses IDF_PATH environment variable
                  - If provided: uses the specified path, allowing different projects to use different ESP-IDF versions.

    Returns:
        tuple: (stdout, stderr) - Installation logs and any error messages
    """
    start_time = time.time()

    # Get ESP-IDF directory path
    try:
        esp_idf_dir = get_esp_idf_dir(idf_path if (idf_path and idf_path.strip()) else None)
    except ValueError as e:
        error_msg = str(e)
        logging.error(f"Failed to get ESP-IDF directory: {error_msg}")
        return "", error_msg

    # Build path to install.sh
    install_script = os.path.join(esp_idf_dir, "install.sh")

    # Check if install.sh exists
    if not os.path.exists(install_script):
        error_msg = f"install.sh not found at {install_script}. Please verify the ESP-IDF path is correct."
        logging.error(error_msg)
        return "", error_msg

    # Change to ESP-IDF directory and execute install.sh
    original_dir = os.getcwd()
    try:
        os.chdir(esp_idf_dir)
        returncode, stdout, stderr = await run_command_async(f"bash {install_script}")

        # Calculate elapsed time
        elapsed_time = time.time() - start_time
        elapsed_minutes = int(elapsed_time // 60)
        elapsed_seconds = elapsed_time % 60

        # Add timing information to stdout
        timing_info = f"\n\n[Installation completed in {elapsed_minutes}m {elapsed_seconds:.2f}s ({elapsed_time:.2f} seconds)]\n"
        stdout_with_timing = stdout + timing_info

        # Log the installation operation
        install_log = f"ESP-IDF installation - Elapsed time: {elapsed_time:.2f}s ({elapsed_minutes}m {elapsed_seconds:.2f}s)\nReturn code: {returncode}\nESP-IDF path: {esp_idf_dir}\nInstall script: {install_script}\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
        open('mcp-install.log', 'w+').write(install_log)
        logging.warning(f"install.sh result - elapsed: {elapsed_time:.2f}s, return code: {returncode}, stdout: {stdout[:200]}..., stderr: {stderr[:200]}...")

        return stdout_with_timing, stderr
    finally:
        os.chdir(original_dir)
```

**`run_pytest`** — [main.py:208-255](https://github.com/horw/esp-mcp/blob/28afddf9ff41ada117bb45fd49b526d3bf89749e/main.py#L208-L255) — used by: `run_pytest`

```python
@mcp.tool()
async def run_pytest(project_path: str, test_path: str = ".", pytest_args: str = "", idf_path: str = None) -> Tuple[str, str]:
    """Run pytest tests in a project. Supports pytest-embedded for ESP-IDF/ESP32 testing.

    This tool uses pytest-embedded (https://espressif-docs.readthedocs-hosted.com/projects/pytest-embedded/en/latest/),
    which is a pytest plugin framework for embedded testing. For ESP-IDF projects, it provides support for running tests
    on ESP32, ESP32-C3, ESP32-S3, and other ESP targets.

    Args:
        project_path: Path to the project directory containing tests
        test_path: Path to test file or directory (default: ".", runs all tests)
        pytest_args: Additional pytest arguments. Common options:
                     - -v: Verbose output
                     - -k EXPRESSION: Run tests matching the expression
                     - -m MARKER: Run tests with specific marker
                     - --target TARGET: Specify ESP target (esp32, esp32c3, esp32s3, esp32c6, esp32h2)
                     - --sdkconfig PATH: Specify sdkconfig config name
        idf_path: Path to ESP-IDF directory. Optional when IDF_PATH environment variable is set.
                  - If None or empty: uses IDF_PATH environment variable
                  - If provided: uses the specified path, allowing different projects to use different ESP-IDF versions.

    Returns:
        tuple: (stdout, stderr) - Test results and any error messages
    """
    original_dir = os.getcwd()
    try:
        os.chdir(project_path)

        # Get ESP-IDF export script
        export_script = get_export_script(idf_path if (idf_path and idf_path.strip()) else None)

        # Build pytest command with environment setup
        pytest_cmd = f"pytest {test_path}"
        if pytest_args:
            pytest_cmd += f" {pytest_args}"

        full_cmd = f"bash -c 'source {export_script} && {pytest_cmd}'"

        returncode, stdout, stderr = await run_command_async(full_cmd)

        # Log the pytest operation
        pytest_log = f"Pytest execution - Return code: {returncode}\nCommand: {full_cmd}\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
        open('mcp-pytest.log', 'w+').write(pytest_log)
        logging.warning(f"pytest result - return code: {returncode}, stdout: {stdout}, stderr: {stderr}")

        return stdout, stderr
    finally:
        os.chdir(original_dir)
```

### hyperb1iss/lucidity-mcp

- Repository: https://github.com/hyperb1iss/lucidity-mcp  
- Tested commit: [`cdcb184bf1e0`](https://github.com/hyperb1iss/lucidity-mcp/tree/cdcb184bf1e0b59f118fa41011d266d8f29fb4ff)  
- License: Apache-2.0  
- Tools: `analyze_changes`

**`get_git_diff`** — [lucidity/tools/code_analysis.py:15-79](https://github.com/hyperb1iss/lucidity-mcp/blob/cdcb184bf1e0b59f118fa41011d266d8f29fb4ff/lucidity/tools/code_analysis.py#L15-L79) — used by: `analyze_changes`

```python
def get_git_diff(workspace_root: str, path: str | None = None) -> tuple[str, str]:
    """Get the current git diff and the staged files content.

    Args:
        workspace_root: The root directory of the workspace/git repository
        path: Optional specific file path to get diff for

    Returns:
        Tuple of (diff_content, staged_files_content)
    """
    logger.debug("Getting git diff%s in workspace %s", f" for path: {path}" if path else "", workspace_root)

    try:
        if not os.path.exists(os.path.join(workspace_root, ".git")):
            logger.error("No .git directory found in workspace root: %s", workspace_root)
            return "", ""

        # Store current directory
        current_dir = os.getcwd()
        logger.debug("Current directory before: %s", current_dir)

        # Change to workspace root
        os.chdir(workspace_root)
        logger.debug("Changed to workspace root: %s", os.getcwd())

        try:
            # Get the git repository root to verify we're in the right place
            git_root = subprocess.run(
                ["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True
            ).stdout.strip()
            logger.debug("Git root directory: %s", git_root)

            # Get the diff
            diff_command = ["git", "diff"]
            if path:
                # Normalize path for Windows/WSL
                normalized_path = path.replace("\\", "/")
                diff_command.append(normalized_path)

            logger.debug("Running diff command: %s", diff_command)
            diff = subprocess.run(diff_command, capture_output=True, text=True, check=True).stdout
            logger.debug("Git diff size: %d bytes", len(diff))

            # Get the staged files content
            staged_command = ["git", "diff", "--cached"]
            if path:
                staged_command.append(normalized_path)

            logger.debug("Running staged command: %s", staged_command)
            staged = subprocess.run(staged_command, capture_output=True, text=True, check=True).stdout
            logger.debug("Git staged diff size: %d bytes", len(staged))

            return diff, staged

        finally:
            # Change back to the original directory
            logger.debug("Changing back to original directory: %s", current_dir)
            os.chdir(current_dir)

    except subprocess.CalledProcessError as e:
        logger.error("Error getting git diff: %s (output: %s)", e, e.output)
        return "", ""
    except Exception as e:
        logger.error("Unexpected error getting git diff: %s", e)
        return "", ""
```

**`get_changed_files`** — [lucidity/tools/code_analysis.py:82-134](https://github.com/hyperb1iss/lucidity-mcp/blob/cdcb184bf1e0b59f118fa41011d266d8f29fb4ff/lucidity/tools/code_analysis.py#L82-L134) — used by: `analyze_changes`

```python
def get_changed_files(workspace_root: str) -> list[str]:
    """Get a list of all modified files (both staged and unstaged).

    Args:
        workspace_root: The root directory of the workspace/git repository

    Returns:
        List of modified file paths
    """
    logger.debug("Getting changed files in workspace %s", workspace_root)

    try:
        if not os.path.exists(os.path.join(workspace_root, ".git")):
            logger.error("No .git directory found in workspace root: %s", workspace_root)
            return []

        # Store current directory
        current_dir = os.getcwd()

        # Change to workspace root
        os.chdir(workspace_root)

        try:
            # Get unstaged modified files
            unstaged_files = (
                subprocess.run(["git", "diff", "--name-only"], capture_output=True, text=True, check=True)
                .stdout.strip()
                .split("\n")
            )

            # Get staged modified files
            staged_files = (
                subprocess.run(["git", "diff", "--cached", "--name-only"], capture_output=True, text=True, check=True)
                .stdout.strip()
                .split("\n")
            )

            # Combine and remove empty entries
            all_files = list(set(filter(None, unstaged_files + staged_files)))
            logger.debug("Found %d changed files", len(all_files))

            return all_files

        finally:
            # Change back to the original directory
            os.chdir(current_dir)

    except subprocess.CalledProcessError as e:
        logger.error("Error getting changed files: %s (output: %s)", e, e.output)
        return []
    except Exception as e:
        logger.error("Unexpected error getting changed files: %s", e)
        return []
```

**`analyze_changes`** — [lucidity/tools/code_analysis.py:287-424](https://github.com/hyperb1iss/lucidity-mcp/blob/cdcb184bf1e0b59f118fa41011d266d8f29fb4ff/lucidity/tools/code_analysis.py#L287-L424) — used by: `analyze_changes`

```python
@mcp.tool("analyze_changes")
def analyze_changes(workspace_root: str = "", path: str = "") -> dict[str, Any]:
    """Prepare git changes for analysis through MCP.

    This tool examines the current git diff, extracts changed code,
    and prepares structured data with context for the AI to analyze.

    The tool doesn't perform analysis itself - it formats the git diff data
    and provides analysis instructions which get passed back to the AI model
    through the Model Context Protocol.

    Args:
        workspace_root: The root directory of the workspace/git repository
        path: Optional specific file path to analyze

    Returns:
        Structured git diff data with analysis instructions for the AI
    """
    logger.info("Starting git change analysis%s in workspace %s", f" for {path}" if path else "", workspace_root)

    if not workspace_root:
        return {"status": "error", "message": "workspace_root parameter is required"}

    # Get git diff
    logger.debug("Fetching git diff...")
    diff_content, staged_content = get_git_diff(workspace_root, path)

    # Get list of all changed files
    changed_files = get_changed_files(workspace_root)

    # Combine diff and staged content for complete changes
    combined_diff = diff_content
    if staged_content:
        combined_diff = combined_diff + "\n" + staged_content if combined_diff else staged_content

    logger.debug("Combined diff size: %d bytes", len(combined_diff))

    if not combined_diff:
        logger.warning("No changes detected in git diff")
        return {"status": "no_changes", "message": "No changes detected in the git diff", "file_list": []}

    # Parse the diff
    logger.debug("Parsing git diff...")
    parsed_diff = parse_git_diff(combined_diff)

    if not parsed_diff:
        logger.warning("No parseable changes in git diff")
        return {
            "status": "no_changes",
            "message": "No parseable changes detected in the git diff",
            "file_list": changed_files,
        }

    logger.info("Found %d files with changes to analyze", len(parsed_diff))

    # Process each changed file
    analysis_results = {}
    file_list = []

    for filename, diff_info in parsed_diff.items():
        logger.debug("Processing file: %s (status: %s)", filename, diff_info["status"])
        file_list.append(filename)

        # Skip certain files
        if filename.endswith((".lock", ".sum", ".mod", "package-lock.json", "yarn.lock", ".DS_Store")):
            logger.debug("Skipping excluded file: %s", filename)
            continue

        try:
            # Extract original and modified code
            logger.debug("Extracting code changes for %s", filename)
            original_code, modified_code = extract_code_from_diff(diff_info)

            # Skip if no significant code changes
            if len(modified_code.strip()) < 10:
                logger.debug("Skipping %s - insufficient code changes (< 10 chars)", filename)
                continue

            # Detect language
            language = detect_language(filename)
            logger.debug("Detected language for %s: %s", filename, language)

            # Create a prompt for analysis
            logger.debug("Generating analysis prompt for %s", filename)
            from ..prompts import analyze_changes_prompt

            analysis_prompt = analyze_changes_prompt(
                code=modified_code, language=language, original_code=original_code if original_code else None
            )
            logger.debug("Generated analysis prompt of size: %d chars", len(analysis_prompt))

            # Store the analysis prompt to be returned
            analysis_results[filename] = {
                "status": diff_info["status"],
                "language": language,
                "analysis_prompt": analysis_prompt,
                "raw_diff": diff_info["raw_diff"],
                "original_code": original_code,
                "modified_code": modified_code,
            }
            logger.info("Successfully analyzed %s", filename)

        except Exception as e:
            logger.error("Error analyzing %s: %s", filename, e)
            analysis_results[filename] = {"status": "error", "message": f"Error analyzing file: {e!s}"}

    logger.info("Code analysis complete - processed %d files", len(analysis_results))

    # Return results with instructions for AI analysis
    return {
        "status": "success",
        "file_count": len(analysis_results),
        "file_list": file_list,
        "all_changed_files": changed_files,
        "results": analysis_results,
        "instructions": """
This data contains git changes that you should analyze for code quality issues.
As an AI model receiving this through MCP, your task is to:

1. Review each changed file:
```
*… cut: 18 more lines (see link)*

### narumiruna/yfinance-mcp

- Repository: https://github.com/narumiruna/yfinance-mcp  
- Tested commit: [`9ce2bdab9779`](https://github.com/narumiruna/yfinance-mcp/tree/9ce2bdab97799cd583492d321bbb339a99002553)  
- License: MIT  
- Tools: `yfinance_get_price_history`

**`get_price_history`** — [src/yfmcp/server.py:1372-1470](https://github.com/narumiruna/yfinance-mcp/blob/9ce2bdab97799cd583492d321bbb339a99002553/src/yfmcp/server.py#L1372-L1470) — used by: `yfinance_get_price_history`

```python
@mcp.tool(
    name="yfinance_get_price_history",
    annotations=ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    ),
)
async def get_price_history(
    symbol: Annotated[str, Field(description="Stock ticker symbol (e.g., 'AAPL', 'GOOGL', 'MSFT')")],
    period: Annotated[
        Period,
        Field(
            description=(
                "Time range: '1d'/'5d' (days), '1mo'/'3mo'/'6mo' (months), "
                "'1y'/'2y'/'5y'/'10y' (years), 'ytd' (year-to-date), 'max' (all available data)"
            )
        ),
    ] = "1mo",
    interval: Annotated[
        Interval,
        Field(
            description=(
                "Data granularity: '1m'/'5m'/'15m'/'30m' (minutes), '1h' (hour), "
                "'1d'/'5d' (days), '1wk' (week), '1mo'/'3mo' (months). "
                "Short intervals require short periods (e.g., '1m' interval only works with '1d'/'5d' period)"
            )
        ),
    ] = "1d",
    chart_type: Annotated[
        ChartType | None,
        Field(
            description=(
                "Optional visualization: "
                "'price_volume' (candlestick chart with volume bars), "
                "'vwap' (Volume Weighted Average Price overlay), "
                "'volume_profile' (volume distribution by price level). "
                "Omit for tabular data"
            )
        ),
    ] = None,
    prepost: Annotated[
        bool,
        Field(description="Include pre-market and post-market data when available"),
    ] = False,
) -> str | ImageContent:
    """Fetch historical price data and optionally generate technical analysis charts.

    When chart_type is None, returns Markdown table with columns:
    - Date: Trading date (index)
    - Open: Opening price
    - High: Highest price
    - Low: Lowest price
    - Close: Closing price
    - Volume: Trading volume
    - Dividends: Dividend payments (if any)
    - Stock Splits: Split events (if any)

    When chart_type is specified, returns a chart image:
    - 'price_volume': Candlestick chart with volume bars
    - 'vwap': Price with Volume Weighted Average Price overlay
    - 'volume_profile': Volume distribution by price level

    Set prepost=True to include pre-market and post-market data when available.

    Note: Not all period/interval combinations are valid. Minute intervals (1m, 5m, etc.)
    only work with short periods (1d, 5d).
    """
    try:
        ticker = await asyncio.to_thread(yf.Ticker, symbol)
        df = await asyncio.to_thread(
            ticker.history,
            period=period,
            interval=interval,
            prepost=prepost,
            rounding=True,
            raise_errors=True,
        )
    except _RETRYABLE_YFINANCE_EXCEPTIONS as exc:
        return _create_retryable_error_response(
            f"fetching price history for '{symbol}'",
            exc,
            _price_history_details(symbol, period, interval, prepost),
        )
    except (YFTzMissingError, YFInvalidPeriodError) as exc:
        return _create_price_history_no_data_response(symbol, period, interval, prepost, exc)
    except YFPricesMissingError as exc:
        return _create_price_history_prices_missing_error_response(symbol, period, interval, prepost, exc)
    except Exception as exc:
        return _create_price_history_api_error_response(symbol, period, interval, prepost, exc)

    if df.empty:
        return _create_price_history_no_data_response(symbol, period, interval, prepost)

    if chart_type is None:
        return df.to_markdown()

    return generate_chart(symbol=symbol, df=df, chart_type=chart_type)
```

### openags/paper-search-mcp

- Repository: https://github.com/openags/paper-search-mcp  
- Tested commit: [`234678ab2310`](https://github.com/openags/paper-search-mcp/tree/234678ab231074a7977320978ee0496dcdaddd1f)  
- License: MIT  
- Tools: `download_arxiv`, `download_base`, `download_citeseerx`, `download_doaj`, `download_hal`, `download_scihub`, `download_semantic`, `download_ssrn`, `download_with_fallback`, `download_zenodo`, `read_arxiv_paper`, `read_base_paper`, `read_citeseerx_paper`, `read_doaj_paper`, `read_hal_paper`, `read_iacr_paper`, `read_semantic_paper`, `read_ssrn_paper`, `read_zenodo_paper`

**`download_pdf`** — [paper_search_mcp/academic_platforms/arxiv.py:81-88](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/arxiv.py#L81-L88) — used by: `download_arxiv`, `read_arxiv_paper`

```python
    def download_pdf(self, paper_id: str, save_path: str) -> str:
        pdf_url = f"https://arxiv.org/pdf/{paper_id}.pdf"
        response = requests.get(pdf_url)
        os.makedirs(save_path, exist_ok=True)
        output_file = f"{save_path}/{paper_id}.pdf"
        with open(output_file, 'wb') as f:
            f.write(response.content)
        return output_file
```

**`read_paper`** — [paper_search_mcp/academic_platforms/arxiv.py:90-117](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/arxiv.py#L90-L117) — used by: `read_arxiv_paper`

```python
    def read_paper(self, paper_id: str, save_path: str = "./downloads") -> str:
        """Read a paper and convert it to text format.
        
        Args:
            paper_id: arXiv paper ID
            save_path: Directory where the PDF is/will be saved
            
        Returns:
            str: The extracted text content of the paper
        """
        # First ensure we have the PDF
        pdf_path = f"{save_path}/{paper_id}.pdf"
        if not os.path.exists(pdf_path):
            pdf_path = self.download_pdf(paper_id, save_path)
        
        # Read the PDF
        try:
            reader = PdfReader(pdf_path)
            text = ""
            
            # Extract text from each page
            for page in reader.pages:
                text += page.extract_text() + "\n"
            
            return text.strip()
        except Exception as e:
            print(f"Error reading PDF for paper {paper_id}: {e}")
            return ""
```

**`download_pdf`** — [paper_search_mcp/academic_platforms/base_search.py:155-202](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/base_search.py#L155-L202) — used by: `download_base`, `read_base_paper`

```python
    def download_pdf(self, paper_id: str, save_path: str) -> str:
        """Download PDF for a BASE record.

        BASE often provides direct PDF links in metadata.

        Args:
            paper_id: BASE identifier or OAI-PMH identifier
            save_path: Directory to save PDF

        Returns:
            Path to saved PDF file

        Raises:
            NotImplementedError: If PDF cannot be downloaded
        """
        # Try parent method first (searches for PDF URL)
        try:
            return super().download_pdf(paper_id, save_path)
        except Exception as e:
            logger.warning(f"Parent download failed: {e}")

        # Try alternative approach: search for paper and use first PDF link
        papers = self.search(paper_id, max_results=1)
        if not papers:
            raise ValueError(f"BASE record not found: {paper_id}")

        paper = papers[0]
        if paper.pdf_url:
            import os
            import requests
            response = self.session.get(paper.pdf_url, timeout=30)
            response.raise_for_status()
            os.makedirs(save_path, exist_ok=True)

            # Create safe filename
            safe_id = paper_id.replace('/', '_').replace(':', '_')
            filename = f"base_{safe_id}.pdf"
            output_file = os.path.join(save_path, filename)

            with open(output_file, 'wb') as f:
                f.write(response.content)

            logger.info(f"Downloaded PDF to {output_file}")
            return output_file

        raise NotImplementedError(
            f"No PDF available for BASE record: {paper_id}"
        )
```

**`__init__`** — [paper_search_mcp/academic_platforms/citeseerx.py:29-43](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/citeseerx.py#L29-L43) — used by: `download_citeseerx`, `read_citeseerx_paper`

```python
    def __init__(self, api_key: Optional[str] = None):
        """
        Initialize CiteSeerX searcher.

        Args:
            api_key: Optional API key (CiteSeerX API is generally open access)
        """
        self.api_key = api_key or get_env("CITESEERX_API_KEY", "")
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'paper-search-mcp/1.0 (https://github.com/openags/paper-search-mcp)',
            'Accept': 'application/json'
        })
        if self.api_key:
            self.session.headers.update({'Authorization': f'Bearer {self.api_key}'})
```

**`_get`** — [paper_search_mcp/academic_platforms/citeseerx.py:45-64](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/citeseerx.py#L45-L64) — used by: `download_citeseerx`, `read_citeseerx_paper`

```python
    def _get(self, url: str, **kwargs) -> requests.Response:
        """GET wrapper with SSL fallback and archive-redirect detection."""
        kwargs.setdefault('timeout', 30)
        try:
            resp = self.session.get(url, **kwargs)
        except SSLError:
            logger.warning("CiteSeerX SSL verification failed; retrying without cert verification")
            kwargs['verify'] = False
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            resp = self.session.get(url, **kwargs)

        # If the endpoint redirected to the Wayback Machine the original host
        # is no longer serving live API responses; treat this as unavailable.
        if "web.archive.org" in resp.url:
            raise requests.HTTPError(
                f"CiteSeerX endpoint redirected to web archive ({resp.url}); "
                "the live API is currently unavailable.",
                response=resp,
            )
        return resp
```

**`search`** — [paper_search_mcp/academic_platforms/core.py:42-159](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/core.py#L42-L159) — used by: `download_with_fallback`

```python
    def search(self, query: str, max_results: int = 10, **kwargs) -> List[Paper]:
        """
        Search CORE for open access research papers.

        Args:
            query: Search query string
            max_results: Maximum results to return (CORE API default: 10, max: 100)
            **kwargs: Additional parameters:
                - year: Filter by year
                - language: Filter by language (e.g., 'en')
                - repository: Filter by repository
                - has_fulltext: Filter by full text availability (True/False)

        Returns:
            List[Paper]: List of found papers with metadata
        """
        papers = []

        try:
            # Prepare search parameters
            params = {
                'q': query,
                'limit': min(max_results, 100),  # CORE API max limit is 100
                'offset': 0,
            }

            # Add optional filters
            if 'year' in kwargs:
                params['year'] = kwargs['year']
            if 'language' in kwargs:
                params['language'] = kwargs['language']
            if 'repository' in kwargs:
                params['repository'] = kwargs['repository']
            if 'has_fulltext' in kwargs:
                params['has_fulltext'] = str(kwargs['has_fulltext']).lower()

            # Add other supported parameters
            supported_params = ['publishedAfter', 'publishedBefore', 'doi', 'issn', 'isbn']
            for param in supported_params:
                if param in kwargs:
                    params[param] = kwargs[param]

            response = None
            for attempt in range(3):
                try:
                    candidate = self.session.get(f"{self.BASE_URL}/search/works", params=params, timeout=30)

                    if candidate.status_code in self.RETRYABLE_STATUS_CODES:
                        wait_seconds = min(8, 2 ** attempt)
                        logger.warning(
                            "CORE request returned %s (attempt %s/3). Retrying in %ss",
                            candidate.status_code,
                            attempt + 1,
                            wait_seconds,
                        )
                        time.sleep(wait_seconds)
                        continue

                    if candidate.status_code in {401, 403} and self.api_key:
                        logger.warning(
                            "CORE API key was rejected (status=%s). Retrying once without key.",
                            candidate.status_code,
                        )
                        fallback_headers = {
                            'User-Agent': self.session.headers.get('User-Agent', ''),
                            'Accept': self.session.headers.get('Accept', 'application/json'),
                        }
                        candidate = requests.get(
                            f"{self.BASE_URL}/search/works",
                            params=params,
                            headers=fallback_headers,
                            timeout=30,
                        )

                    candidate.raise_for_status()
                    response = candidate
                    break
                except requests.Timeout:
                    wait_seconds = min(8, 2 ** attempt)
                    logger.warning(
                        "CORE request timed out (attempt %s/3). Retrying in %ss",
                        attempt + 1,
                        wait_seconds,
                    )
                    time.sleep(wait_seconds)

            if response is None:
                return papers

            data = response.json()

            # Parse results
            results = data.get('results', [])
            for item in results:
                try:
                    paper = self._parse_item(item)
                    if paper:
                        papers.append(paper)
                        if len(papers) >= max_results:
                            break
                except Exception as e:
                    logger.warning(f"Error parsing CORE item: {e}")
                    continue

            logger.info(f"CORE search returned {len(papers)} papers for query: {query}")

        except requests.RequestException as e:
            status_code = getattr(getattr(e, 'response', None), 'status_code', None)
            if status_code == 401:
                logger.error("CORE API authentication failed. Check your API key.")
            elif status_code == 429:
                logger.error("CORE API rate limit exceeded. Consider adding API key or reducing frequency.")
            else:
                logger.error(f"CORE search request error (status={status_code}): {e}")
        except Exception as e:
            logger.error(f"Unexpected error in CORE search: {e}")

        return papers
```

**`__init__`** — [paper_search_mcp/academic_platforms/doaj.py:30-52](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/doaj.py#L30-L52) — used by: `download_doaj`, `read_doaj_paper`

```python
    def __init__(self, api_key: Optional[str] = None):
        """Initialize DOAJ searcher.

        Args:
            api_key: DOAJ API key (optional, free registration required)
                     Can also be set via DOAJ_API_KEY environment variable.
        """
        self.api_key = api_key or get_env("DOAJ_API_KEY", "")
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': self.USER_AGENT,
            'Accept': 'application/json'
        })

        if self.api_key:
            self.session.headers.update({'X-API-Key': self.api_key})
            logger.info("DOAJ API key configured")
        else:
            logger.warning(
                "No DOAJ API key provided. Searches will use public access "
                "with rate limits (100 requests/hour). "
                "Get a free API key at: https://doaj.org/apply-for-api-key/"
            )
```

**`search`** — [paper_search_mcp/academic_platforms/doaj.py:54-148](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/doaj.py#L54-L148) — used by: `download_doaj`, `read_doaj_paper`

```python
    def search(self, query: str, max_results: int = 10, **kwargs) -> List[Paper]:
        """Search DOAJ for open access journal articles.

        Args:
            query: Search query string (supports Lucene query syntax)
            max_results: Maximum number of results (1-100, DOAJ default: 10)
            **kwargs: Additional parameters:
                - year: Filter by publication year (e.g., 2023)
                - journal: Filter by journal ISSN or title
                - publisher: Filter by publisher
                - country: Filter by country
                - language: Filter by language (e.g., 'en')
                - subject: Filter by subject category
                - open_access: Filter by open access status (default: True for DOAJ)
                - sort: Sort field (e.g., 'created_date', 'title')
                - sort_dir: Sort direction ('asc' or 'desc')

        Returns:
            List of Paper objects
        """
        if max_results > 100:
            max_results = 100  # DOAJ API limit per request
        if max_results < 1:
            max_results = 10

        papers = []
        page_size = min(max_results, 100)  # DOAJ max page size
        page = 1

        try:
            # Build Lucene query
            lucene_query = self._build_lucene_query(query, kwargs)

            params = {
                'page': page,
                'pageSize': page_size,
                'query': lucene_query
            }

            # Add sorting
            if 'sort' in kwargs:
                params['sort'] = kwargs['sort']
                if 'sort_dir' in kwargs and kwargs['sort_dir'] in ('asc', 'desc'):
                    params['sort_dir'] = kwargs['sort_dir']

            # Make request to DOAJ API
            encoded_query = quote(query.strip() or "*", safe="")
            search_url = f"{self.BASE_URL}/search/articles/{encoded_query}"
            response = self.session.get(
                search_url,
                params=params,
                timeout=30
            )
            response.raise_for_status()

            data = response.json()

            # Check for API errors
            if 'error' in data:
                logger.error(f"DOAJ API error: {data['error']}")
                return papers

            total = data.get('total', 0)
            logger.info(f"DOAJ search found {total} total results")

            # Parse results
            results = data.get('results', [])
            for item in results:
                if len(papers) >= max_results:
                    break

                try:
                    paper = self._parse_doaj_item(item)
                    if paper:
                        papers.append(paper)
                except Exception as e:
                    logger.warning(f"Error parsing DOAJ item: {e}")
                    continue

            # Rate limiting - be polite to DOAJ API
            # Public access: 100 requests/hour, API key: higher limits
            time.sleep(0.5 if self.api_key else 1.0)

        except requests.exceptions.RequestException as e:
            logger.error(f"DOAJ API request failed: {e}")
            if hasattr(e, 'response') and e.response is not None:
                logger.error(f"Response status: {e.response.status_code}")
                if e.response.status_code == 429:
                    logger.warning("DOAJ rate limit exceeded. Consider using API key.")
        except ValueError as e:
            logger.error(f"Failed to parse DOAJ JSON response: {e}")
        except Exception as e:
            logger.error(f"Unexpected error in DOAJ search: {e}")

        return papers[:max_results]
```

**`download_pdf`** — [paper_search_mcp/academic_platforms/doaj.py:360-414](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/doaj.py#L360-L414) — used by: `download_doaj`, `read_doaj_paper`

```python
    def download_pdf(self, paper_id: str, save_path: str) -> str:
        """Download PDF for a DOAJ article.

        DOAJ provides direct PDF links for open access articles.

        Args:
            paper_id: DOAJ article ID or DOI
            save_path: Directory to save PDF

        Returns:
            Path to saved PDF file

        Raises:
            ValueError: If paper not found or no PDF available
            IOError: If download fails
        """
        # Try to get paper info first
        papers = self.search(paper_id, max_results=1)
        if not papers:
            raise ValueError(f"DOAJ article not found: {paper_id}")

        paper = papers[0]
        if not paper.pdf_url:
            # Try to construct PDF URL from DOI
            if paper.doi:
                # Some publishers provide direct PDF links via DOI
                pdf_url = f"https://doi.org/{paper.doi}"
                # But we need to check if it's actually a PDF
                # For now, try the URL
                paper.pdf_url = pdf_url
            else:
                raise ValueError(f"No PDF available for DOAJ article: {paper_id}")

        # Download PDF
        import os
        response = self.session.get(paper.pdf_url, timeout=30)
        response.raise_for_status()

        # Check if response is actually PDF
        content_type = response.headers.get('content-type', '')
        if 'pdf' not in content_type.lower() and not paper.pdf_url.lower().endswith('.pdf'):
            logger.warning(f"Response may not be PDF: {content_type}")

        os.makedirs(save_path, exist_ok=True)

        # Create safe filename
        safe_id = paper_id.replace('/', '_').replace(':', '_')
        filename = f"doaj_{safe_id}.pdf"
        output_file = os.path.join(save_path, filename)

        with open(output_file, 'wb') as f:
            f.write(response.content)

        logger.info(f"Downloaded PDF to {output_file}")
        return output_file
```

**`read_paper`** — [paper_search_mcp/academic_platforms/doaj.py:416-446](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/doaj.py#L416-L446) — used by: `read_doaj_paper`

```python
    def read_paper(self, paper_id: str, save_path: str = "./downloads") -> str:
        """Read paper text from PDF.

        Args:
            paper_id: Paper identifier
            save_path: Directory where PDF is/will be saved

        Returns:
            Extracted text content

        Raises:
            NotImplementedError: If PDF cannot be read
        """
        try:
            # Try to download PDF first
            pdf_path = self.download_pdf(paper_id, save_path)

            # Extract text from PDF
            from pypdf import PdfReader
            reader = PdfReader(pdf_path)
            text = ""
            for page in reader.pages:
                page_text = page.extract_text()
                if page_text:
                    text += page_text + "\n"
            return text.strip()
        except Exception as e:
            logger.error(f"Error reading DOAJ paper {paper_id}: {e}")
            raise NotImplementedError(
                f"Cannot read paper from DOAJ: {e}"
            )
```

**`search`** — [paper_search_mcp/academic_platforms/europepmc.py:27-93](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/europepmc.py#L27-L93) — used by: `download_with_fallback`

```python
    def search(self, query: str, max_results: int = 10, **kwargs) -> List[Paper]:
        """
        Search Europe PMC for biomedical literature.

        Args:
            query: Search query string
            max_results: Maximum results to return (Europe PMC default: 25, max: 1000)
            **kwargs: Additional parameters:
                - year: Filter by publication year
                - has_fulltext: Filter by full text availability (True/False)
                - open_access: Filter by open access status (True/False)
                - source: Filter by source (e.g., 'MED', 'PMC', 'AGR')

        Returns:
            List[Paper]: List of found papers with metadata
        """
        papers = []

        try:
            # Prepare search parameters
            params = {
                'query': query,
                'pageSize': min(max_results, 100),  # Use pageSize parameter
                'format': 'json',
                'resultType': 'core',
            }

            # Add optional filters
            if 'year' in kwargs:
                params['year'] = kwargs['year']
            if 'has_fulltext' in kwargs:
                params['has_fulltext'] = 'y' if kwargs['has_fulltext'] else 'n'
            if 'open_access' in kwargs:
                params['open_access'] = 'y' if kwargs['open_access'] else 'n'
            if 'source' in kwargs:
                params['source'] = kwargs['source']

            # Europe PMC supports sorting
            if 'sort' in kwargs:
                params['sort'] = kwargs['sort']

            # Make API request
            response = self.session.get(f"{self.BASE_URL}/search", params=params, timeout=30)
            response.raise_for_status()
            data = response.json()

            # Parse results
            result_list = data.get('resultList', {}).get('result', [])
            for item in result_list:
                try:
                    paper = self._parse_item(item)
                    if paper:
                        papers.append(paper)
                        if len(papers) >= max_results:
                            break
                except Exception as e:
                    logger.warning(f"Error parsing Europe PMC item: {e}")
                    continue

            logger.info(f"Europe PMC search returned {len(papers)} papers for query: {query}")

        except requests.RequestException as e:
            logger.error(f"Europe PMC search request error: {e}")
        except Exception as e:
            logger.error(f"Unexpected error in Europe PMC search: {e}")

        return papers
```

**`download_pdf`** — [paper_search_mcp/academic_platforms/hal.py:120-153](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/hal.py#L120-L153) — used by: `download_hal`, `read_hal_paper`

```python
    def download_pdf(self, paper_id: str, save_path: str = "./downloads") -> str:
        """Download an open-access PDF from HAL.

        Args:
            paper_id: HAL identifier (e.g. ``hal-01234567``) or the value
                returned in ``paper.paper_id`` (``hal:<id>``).
            save_path: Directory to save the downloaded PDF.

        Returns:
            Absolute path to saved PDF or an error message string.
        """
        import os

        hal_id = self._normalise_id(paper_id)
        pdf_url = self._resolve_pdf_url(hal_id)
        if not pdf_url:
            return (
                f"No open-access PDF found on HAL for {hal_id}. "
                "The document may be metadata-only or under embargo."
            )

        os.makedirs(save_path, exist_ok=True)
        safe_name = re.sub(r"[^a-zA-Z0-9._-]+", "_", hal_id) or hal_id
        output_path = os.path.join(save_path, f"hal_{safe_name}.pdf")

        try:
            dl_response = self.session.get(pdf_url, stream=True, timeout=60)
            dl_response.raise_for_status()
            with open(output_path, "wb") as fh:
                for chunk in dl_response.iter_content(chunk_size=8192):
                    fh.write(chunk)
            return output_path
        except Exception as exc:
            return f"Failed to download HAL PDF from {pdf_url}: {exc}"
```

**`read_paper`** — [paper_search_mcp/academic_platforms/hal.py:155-182](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/hal.py#L155-L182) — used by: `read_hal_paper`

```python
    def read_paper(self, paper_id: str, save_path: str = "./downloads") -> str:
        """Download and extract text from a HAL PDF.

        Args:
            paper_id: HAL paper ID.
            save_path: Directory where the PDF is/will be saved.

        Returns:
            Extracted text content or error message.
        """
        path = self.download_pdf(paper_id, save_path)
        if not path.endswith(".pdf"):
            return path

        try:
            from pypdf import PdfReader

            reader = PdfReader(path)
            text_parts = [
                page.extract_text() for page in reader.pages if page.extract_text()
            ]
            return (
                "\n\n".join(text_parts) if text_parts else "No extractable text in PDF."
            )
        except ImportError:
            return f"PDF downloaded to {path}. Install 'pypdf' to extract text."
        except Exception as exc:
            return f"PDF downloaded to {path} but text extraction failed: {exc}"
```

**`_resolve_pdf_url`** — [paper_search_mcp/academic_platforms/hal.py:196-210](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/hal.py#L196-L210) — used by: `download_hal`, `read_hal_paper`

```python
    def _resolve_pdf_url(self, hal_id: str) -> str:
        """Return the direct PDF download URL for a known HAL ID, if available."""
        # HAL's canonical PDF endpoint pattern
        candidate = f"https://hal.archives-ouvertes.fr/{hal_id}/document"
        try:
            head = self.session.head(candidate, allow_redirects=True, timeout=10)
            content_type = head.headers.get("content-type", "").lower()
            if head.status_code == 200 and "pdf" in content_type:
                return head.url if head.url else candidate
            # Even if content-type is not pdf, if redirect lands at a PDF URL, use it
            if head.status_code == 200:
                return candidate
        except Exception:
            pass
        return ""
```

**`read_paper`** — [paper_search_mcp/academic_platforms/iacr.py:225-292](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/iacr.py#L225-L292) — used by: `read_iacr_paper`

```python
    def read_paper(self, paper_id: str, save_path: str = "./downloads") -> str:
        """
        Download and extract text from IACR paper PDF

        Args:
            paper_id: IACR paper ID
            save_path: Directory to save downloaded PDF

        Returns:
            str: Extracted text from the PDF or error message
        """
        try:
            # First get paper details to get the PDF URL
            paper = self.get_paper_details(paper_id)
            if not paper or not paper.pdf_url:
                return f"Error: Could not find PDF URL for paper {paper_id}"

            # Download the PDF
            pdf_response = requests.get(paper.pdf_url, timeout=30)
            pdf_response.raise_for_status()

            # Create download directory if it doesn't exist
            os.makedirs(save_path, exist_ok=True)

            # Save the PDF
            filename = f"iacr_{paper_id.replace('/', '_')}.pdf"
            pdf_path = os.path.join(save_path, filename)

            with open(pdf_path, "wb") as f:
                f.write(pdf_response.content)

            # Extract text using PyPDF
            reader = PdfReader(pdf_path)
            text = ""

            for page_num, page in enumerate(reader.pages):
                try:
                    page_text = page.extract_text()
                    if page_text:
                        text += f"\n--- Page {page_num + 1} ---\n"
                        text += page_text + "\n"
                except Exception as e:
                    logger.warning(
                        f"Failed to extract text from page {page_num + 1}: {e}"
                    )
                    continue

            if not text.strip():
                return (
                    f"PDF downloaded to {pdf_path}, but unable to extract readable text"
                )

            # Add paper metadata at the beginning
            metadata = f"Title: {paper.title}\n"
            metadata += f"Authors: {', '.join(paper.authors)}\n"
            metadata += f"Published Date: {paper.published_date}\n"
            metadata += f"URL: {paper.url}\n"
            metadata += f"PDF downloaded to: {pdf_path}\n"
            metadata += "=" * 80 + "\n\n"

            return metadata + text.strip()

        except requests.RequestException as e:
            logger.error(f"Error downloading PDF: {e}")
            return f"Error downloading PDF: {e}"
        except Exception as e:
            logger.error(f"Read paper error: {e}")
            return f"Error reading paper: {e}"
```

**`get_paper_details`** — [paper_search_mcp/academic_platforms/iacr.py:294-426](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/iacr.py#L294-L426) — used by: `read_iacr_paper`

```python
    def get_paper_details(self, paper_id: str) -> Optional[Paper]:
        """
        Fetch detailed information for a specific IACR paper

        Args:
            paper_id: IACR paper ID (e.g., "2009/101") or full URL

        Returns:
            Paper: Detailed paper object with full metadata
        """
        try:
            # Handle both paper ID and full URL
            if paper_id.startswith("http"):
                paper_url = paper_id
                # Extract paper ID from URL
                parts = paper_url.split("/")
                if len(parts) >= 2:
                    paper_id = f"{parts[-2]}/{parts[-1]}"
            else:
                paper_url = f"{self.IACR_BASE_URL}/{paper_id}"

            # Make request
            response = self.session.get(paper_url)

            if response.status_code != 200:
                logger.error(
                    f"Failed to fetch paper details: HTTP {response.status_code}"
                )
                return None

            # Parse the page
            soup = BeautifulSoup(response.text, "html.parser")

            # Extract title from h3 element
            title = ""
            title_elem = soup.find("h3", class_="mb-3")
            if title_elem:
                title = title_elem.get_text(strip=True)

            # Extract authors from the italic paragraph
            authors = []
            author_elem = soup.find("p", class_="fst-italic")
            if author_elem:
                author_text = author_elem.get_text(strip=True)
                # Split by " and " to get individual authors
                authors = [
                    author.strip()
                    for author in author_text.replace(" and ", ",").split(",")
                ]

            # Extract abstract from the paragraph with white-space: pre-wrap style
            abstract = ""
            abstract_p = soup.find("p", style="white-space: pre-wrap;")
            if abstract_p:
                abstract = abstract_p.get_text(strip=True)

            # Extract metadata using a simpler, safer approach
            publication_info = ""
            keywords = []
            history_entries = []
            last_updated = None

            # Extract publication info
            page_text = soup.get_text()
            lines = page_text.split("\n")

            # Find publication info
            for i, line in enumerate(lines):
                if "Publication info" in line and i + 1 < len(lines):
                    publication_info = lines[i + 1].strip()
                    break

            # Find keywords using CSS selector for keyword badges
            try:
                keyword_elements = soup.select("a.badge.bg-secondary.keyword")
                keywords = [elem.get_text(strip=True) for elem in keyword_elements]
            except Exception:
                keywords = []

            # Find history entries
            history_found = False
            for i, line in enumerate(lines):
                if "History" in line and ":" not in line:
                    history_found = True
                    continue
                elif (
                    history_found
                    and ":" in line
                    and not line.strip().startswith("Short URL")
                ):
                    history_entries.append(line.strip())
                    # Try to extract the last updated date from the first history entry
                    if not last_updated:
                        date_str = line.split(":")[0].strip()
                        try:
                            last_updated = datetime.strptime(date_str, "%Y-%m-%d")
                        except ValueError:
                            pass
                elif history_found and (
                    line.strip().startswith("Short URL")
                    or line.strip().startswith("License")
                ):
                    break

            # Combine history entries
            history = "; ".join(history_entries) if history_entries else ""

            # Construct PDF URL
            pdf_url = f"{self.IACR_BASE_URL}/{paper_id}.pdf"

            # Use last updated date or current date as published date
            published_date = last_updated if last_updated else datetime.now()

            return Paper(
                paper_id=paper_id,
                title=title,
                authors=authors,
                abstract=abstract,
                url=paper_url,
                pdf_url=pdf_url,
```
*… cut: 13 more lines (see link)*

**`search`** — [paper_search_mcp/academic_platforms/oaipmh.py:65-169](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/oaipmh.py#L65-L169) — used by: `download_base`, `read_base_paper`

```python
    def search(self, query: str, max_results: int = 10, **kwargs) -> List[Paper]:
        """Search repository using OAI-PMH ListRecords.

        Args:
            query: Search query string
            max_results: Maximum number of results to return
            **kwargs: Additional parameters:
                - set: OAI-PMH set specification (optional)
                - from_date: Date from which to harvest (YYYY-MM-DD)
                - until_date: Date until which to harvest (YYYY-MM-DD)

        Returns:
            List of Paper objects
        """
        papers = []
        params = {
            'verb': 'ListRecords',
            'metadataPrefix': self.metadata_prefix,
        }

        # Add optional OAI-PMH parameters
        if 'set' in kwargs and kwargs['set']:
            params['set'] = kwargs['set']
        if 'from_date' in kwargs and kwargs['from_date']:
            params['from'] = kwargs['from_date']
        if 'until_date' in kwargs and kwargs['until_date']:
            params['until'] = kwargs['until_date']

        # For simple text queries, we need to filter after retrieval
        # OAI-PMH doesn't support full-text search directly
        # We'll retrieve records and filter locally
        retry_count = 0
        max_retries = 3
        resumption_token = None

        try:
            while len(papers) < max_results:
                # Prepare request parameters
                request_params = params.copy()
                if resumption_token:
                    request_params = {
                        'verb': 'ListRecords',
                        'resumptionToken': resumption_token
                    }

                # Make OAI-PMH request
                response = self.session.get(
                    self.base_url,
                    params=request_params,
                    timeout=30
                )
                response.raise_for_status()

                # Parse XML response
                root = ET.fromstring(response.content)

                # Check for OAI-PMH errors
                error_elem = root.find(f'.//{{{OAI_NS}}}error')
                if error_elem is not None:
                    error_code = error_elem.get('code', 'unknown')
                    error_msg = error_elem.text or f"OAI-PMH error: {error_code}"
                    logger.warning(f"OAI-PMH error: {error_code} - {error_msg}")
                    break

                # Process records
                records = root.findall(f'.//{{{OAI_NS}}}record')
                for record in records:
                    if len(papers) >= max_results:
                        break

                    try:
                        paper = self._parse_oai_record(record)
                        if paper:
                            # Apply query filter (OAI-PMH doesn't support search natively)
                            if query and self._matches_query(paper, query):
                                papers.append(paper)
                            elif not query:  # If no query, include all records
                                papers.append(paper)
                    except Exception as e:
                        logger.warning(f"Error parsing OAI-PMH record: {e}")
                        continue

                # Check for resumption token
                token_elem = root.find(f'.//{{{OAI_NS}}}resumptionToken')
                if token_elem is not None and token_elem.text:
                    resumption_token = token_elem.text
                    # Respect requested delay if specified
                    cursor = token_elem.get('cursor')
                    if cursor and token_elem.get('completeListSize'):
                        total = int(token_elem.get('completeListSize'))
                        logger.debug(f"OAI-PMH pagination: {cursor}/{total}")
                else:
                    break  # No more records

                # Rate limiting - small delay between requests
                time.sleep(0.5)

        except requests.exceptions.RequestException as e:
            logger.error(f"OAI-PMH request failed: {e}")
        except ET.ParseError as e:
            logger.error(f"Failed to parse OAI-PMH XML response: {e}")
        except Exception as e:
            logger.error(f"Unexpected error in OAI-PMH search: {e}")

        return papers[:max_results]
```

**`download_pdf`** — [paper_search_mcp/academic_platforms/oaipmh.py:380-411](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/oaipmh.py#L380-L411) — used by: `download_base`, `read_base_paper`

```python
    def download_pdf(self, paper_id: str, save_path: str) -> str:
        """Download PDF for a paper.

        OAI-PMH repositories often provide PDF links in metadata.
        Subclasses should override if they can provide direct PDF access.

        Args:
            paper_id: Paper identifier
            save_path: Directory to save PDF

        Returns:
            Path to saved PDF file

        Raises:
            NotImplementedError: If PDF download not supported
        """
        # Try to find PDF URL via search
        papers = self.search(paper_id, max_results=1)
        if papers and papers[0].pdf_url:
            import os
            response = self.session.get(papers[0].pdf_url, timeout=30)
            response.raise_for_status()
            os.makedirs(save_path, exist_ok=True)
            filename = f"{paper_id.replace('/', '_')}.pdf"
            output_file = os.path.join(save_path, filename)
            with open(output_file, 'wb') as f:
                f.write(response.content)
            return output_file

        raise NotImplementedError(
            f"{self.__class__.__name__} does not support direct PDF downloads."
        )
```

**`read_paper`** — [paper_search_mcp/academic_platforms/oaipmh.py:413-441](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/oaipmh.py#L413-L441) — used by: `read_base_paper`

```python
    def read_paper(self, paper_id: str, save_path: str = "./downloads") -> str:
        """Read paper text from PDF.

        Args:
            paper_id: Paper identifier
            save_path: Directory where PDF is/will be saved

        Returns:
            Extracted text content

        Raises:
            NotImplementedError: If PDF reading not supported
        """
        try:
            # Try to download PDF first
            pdf_path = self.download_pdf(paper_id, save_path)

            # Extract text from PDF
            from pypdf import PdfReader
            reader = PdfReader(pdf_path)
            text = ""
            for page in reader.pages:
                text += page.extract_text() + "\n"
            return text.strip()
        except Exception as e:
            logger.error(f"Error reading paper {paper_id}: {e}")
            raise NotImplementedError(
                f"Cannot read paper from {self.__class__.__name__}: {e}"
            )
```

**`_search_with_retry`** — [paper_search_mcp/academic_platforms/openaire.py:45-125](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/openaire.py#L45-L125) — used by: `download_with_fallback`

```python
    def _search_with_retry(self, query: str, max_results: int, **kwargs) -> List[Paper]:
        request_profiles = [
            {
                'params': {
                    'keywords': query,
                    'page': 1,
                    'size': min(max_results, 100),
                },
            },
            {
                'params': {
                    'keywords': query,
                    'page': 0,
                    'size': min(max_results, 100),
                },
                'headers': {
                    'Accept': 'application/xml',
                },
            },
            {
                'params': {
                    'keywords': query,
                    'page': 1,
                    'size': min(max_results, 100),
                },
                'use_raw_request': True,
                'headers': {
                    'User-Agent': 'Mozilla/5.0',
                    'Accept': 'application/xml,text/xml;q=0.9,*/*;q=0.8',
                },
            },
        ]

        last_error: Optional[Exception] = None
        for profile in request_profiles:
            for attempt in range(3):
                try:
                    if profile.get('use_raw_request'):
                        response = requests.get(
                            self.RESEARCH_PRODUCTS_URL,
                            params=profile['params'],
                            headers=profile.get('headers'),
                            timeout=30,
                        )
                    else:
                        response = self._get(
                            self.RESEARCH_PRODUCTS_URL,
                            params=profile['params'],
                            headers=profile.get('headers'),
                        )

                    if response.status_code in self.RETRYABLE_STATUS_CODES:
                        wait_seconds = min(8, 2 ** attempt)
                        logger.warning(
                            "OpenAIRE request returned %s (attempt %s/3). Retrying in %ss",
                            response.status_code,
                            attempt + 1,
                            wait_seconds,
                        )
                        time.sleep(wait_seconds)
                        continue

                    response.raise_for_status()
                    root = ET.fromstring(response.content)
                    papers: List[Paper] = []
                    result_nodes = self._find_top_level_results(root)

                    for node in result_nodes:
                        paper = self._parse_openaire_xml_result(node)
                        if paper and self._matches_filters(paper, kwargs):
                            papers.append(paper)
                        if len(papers) >= max_results:
                            break

                    return papers
                except Exception as exc:
                    last_error = exc

        if last_error:
            raise last_error
        return []
```

**`search`** — [paper_search_mcp/academic_platforms/pmc.py:34-101](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/pmc.py#L34-L101) — used by: `download_with_fallback`

```python
    def search(self, query: str, max_results: int = 10, **kwargs) -> List[Paper]:
        """
        Search PMC open access articles.

        Args:
            query: Search query string
            max_results: Maximum results to return
            **kwargs: Additional parameters (e.g., from_date, to_date)

        Returns:
            List[Paper]: List of found papers with metadata
        """
        papers = []

        try:
            # Step 1: Use E-utilities to search PMC database
            search_params = {
                'db': 'pmc',
                'term': query,
                'retmax': max_results,
                'retmode': 'xml',
                'tool': 'paper-search-mcp',
                'email': 'openags@example.com'
            }

            search_response = self.session.get(self.EUTILS_SEARCH_URL, params=search_params, timeout=30)
            search_response.raise_for_status()
            search_root = ET.fromstring(search_response.content)

            # Get PMC IDs
            pmcids = [id_elem.text for id_elem in search_root.findall('.//Id') if id_elem.text]
            if not pmcids:
                logger.info(f"No PMC results found for query: {query}")
                return papers

            # Step 2: Fetch compact summaries (more stable than full-text efetch)
            summary_params = {
                'db': 'pmc',
                'id': ','.join(pmcids),
                'retmode': 'xml',
                'tool': 'paper-search-mcp',
                'email': 'openags@example.com'
            }

            summary_response = self.session.get(self.EUTILS_SUMMARY_URL, params=summary_params, timeout=30)
            summary_response.raise_for_status()
            summary_root = ET.fromstring(summary_response.content)

            # Step 3: Parse each summary record
            for docsum in summary_root.findall('.//DocSum'):
                try:
                    paper = self._parse_docsum(docsum)
                    if paper:
                        papers.append(paper)
                        if len(papers) >= max_results:
                            break
                except Exception as e:
                    logger.warning(f"Error parsing PMC summary: {e}")
                    continue

        except requests.RequestException as e:
            logger.error(f"PMC search request error: {e}")
        except ET.ParseError as e:
            logger.error(f"PMC XML parsing error: {e}")
        except Exception as e:
            logger.error(f"Unexpected error in PMC search: {e}")

        return papers
```

**`__init__`** — [paper_search_mcp/academic_platforms/sci_hub.py:18-32](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/sci_hub.py#L18-L32) — used by: `download_scihub`, `download_with_fallback`

```python
    def __init__(self, base_url: str = "https://sci-hub.se", output_dir: str = "./downloads"):
        """Initialize with Sci-Hub URL and output directory."""
        self.base_url = base_url.rstrip("/")
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.session = requests.Session()
        self.session.headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'gzip, deflate',
            'DNT': '1',
            'Connection': 'keep-alive',
            'Upgrade-Insecure-Requests': '1',
        }
```

**`download_pdf`** — [paper_search_mcp/academic_platforms/sci_hub.py:34-75](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/sci_hub.py#L34-L75) — used by: `download_scihub`, `download_with_fallback`

```python
    def download_pdf(self, identifier: str) -> Optional[str]:
        """Download a PDF from Sci-Hub using a DOI, PMID, or URL.

        Args:
            identifier: DOI, PMID, or URL to the paper

        Returns:
            Path to saved PDF or None on failure
        """
        if not identifier.strip():
            return None

        try:
            # Get direct URL to PDF
            pdf_url = self._get_direct_url(identifier)
            if not pdf_url:
                logging.error(f"Could not find PDF URL for identifier: {identifier}")
                return None

            # Download the PDF
            response = self.session.get(pdf_url, verify=False, timeout=30)
            
            if response.status_code != 200:
                logging.error(f"Failed to download PDF, status {response.status_code}")
                return None

            if response.headers.get('Content-Type') != 'application/pdf':
                logging.error("Response is not a PDF")
                return None

            # Generate filename and save
            filename = self._generate_filename(response, identifier)
            file_path = self.output_dir / filename
            
            with open(file_path, 'wb') as f:
                f.write(response.content)
                
            return str(file_path)

        except Exception as e:
            logging.error(f"Error downloading PDF for {identifier}: {e}")
            return None
```

**`_get_direct_url`** — [paper_search_mcp/academic_platforms/sci_hub.py:77-159](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/sci_hub.py#L77-L159) — used by: `download_scihub`, `download_with_fallback`

```python
    def _get_direct_url(self, identifier: str) -> Optional[str]:
        """Get the direct PDF URL from Sci-Hub."""
        try:
            # If it's already a direct PDF URL, return it
            if identifier.endswith('.pdf'):
                return identifier

            # Search on Sci-Hub
            search_url = f"{self.base_url}/{identifier}"
            response = self.session.get(search_url, verify=False, timeout=20)
            
            if response.status_code != 200:
                return None

            soup = BeautifulSoup(response.content, 'html.parser')
            
            # Check for article not found
            if "article not found" in response.text.lower():
                logging.warning("Article not found on Sci-Hub")
                return None

            # Look for embed tag with PDF (most common in modern Sci-Hub)
            embed = soup.find('embed', {'type': 'application/pdf'})
            logging.debug(f"Found embed tag: {embed}")
            if embed:
                src = embed.get('src') if hasattr(embed, 'get') else None
                logging.debug(f"Embed src: {src}")
                if src and isinstance(src, str):
                    if src.startswith('//'):
                        pdf_url = 'https:' + src
                        logging.debug(f"Returning PDF URL: {pdf_url}")
                        return pdf_url
                    elif src.startswith('/'):
                        pdf_url = self.base_url + src
                        logging.debug(f"Returning PDF URL: {pdf_url}")
                        return pdf_url
                    else:
                        logging.debug(f"Returning PDF URL: {src}")
                        return src

            # Look for iframe with PDF (fallback)
            iframe = soup.find('iframe')
            if iframe:
                src = iframe.get('src') if hasattr(iframe, 'get') else None
                if src and isinstance(src, str):
                    if src.startswith('//'):
                        return 'https:' + src
                    elif src.startswith('/'):
                        return self.base_url + src
                    else:
                        return src

            # Look for download button with onclick
            for button in soup.find_all('button'):
                onclick = button.get('onclick', '') if hasattr(button, 'get') else ''
                if isinstance(onclick, str) and 'pdf' in onclick.lower():
                    # Extract URL from onclick JavaScript
                    url_match = re.search(r"location\.href='([^']+)'", onclick)
                    if url_match:
                        url = url_match.group(1)
                        if url.startswith('//'):
                            return 'https:' + url
                        elif url.startswith('/'):
                            return self.base_url + url
                        else:
                            return url

            # Look for direct download links
            for link in soup.find_all('a'):
                href = link.get('href', '') if hasattr(link, 'get') else ''
                if isinstance(href, str) and href and ('pdf' in href.lower() or href.endswith('.pdf')):
                    if href.startswith('//'):
                        return 'https:' + href
                    elif href.startswith('/'):
                        return self.base_url + href
                    elif href.startswith('http'):
                        return href

            return None

        except Exception as e:
            logging.error(f"Error getting direct URL for {identifier}: {e}")
            return None
```

**`get_api_key`** — [paper_search_mcp/academic_platforms/semantic.py:147-159](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/semantic.py#L147-L159) — used by: `download_semantic`, `read_semantic_paper`

```python
    @staticmethod
    def get_api_key() -> Optional[str]:
        """
        Get the Semantic Scholar API key from environment variables.
        Returns None if no API key is set or if it's empty, enabling unauthenticated access.
        """
        api_key = get_env("SEMANTIC_SCHOLAR_API_KEY", "")
        if not api_key or api_key.strip() == "":
            logger.warning(
                "No SEMANTIC_SCHOLAR_API_KEY set or it's empty. Using unauthenticated access with lower rate limits."
            )
            return None
        return api_key.strip()
```

**`request_api`** — [paper_search_mcp/academic_platforms/semantic.py:161-265](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/semantic.py#L161-L265) — used by: `download_semantic`, `read_semantic_paper`

```python
    def request_api(self, path: str, params: dict) -> dict:
        """
        Make a request to the Semantic Scholar API with optional API key.
        """
        max_retries = 3
        api_key = self.get_api_key()
        retry_delay = 5 if api_key is None else 2
        has_retried_without_key = False

        for attempt in range(max_retries):
            try:
                headers = {"x-api-key": api_key} if api_key else {}
                url = f"{self.SEMANTIC_BASE_URL}/{path}"
                response = self.session.get(
                    url, params=params, headers=headers, timeout=30
                )

                if (
                    response.status_code == 403
                    and api_key
                    and not has_retried_without_key
                ):
                    logger.warning(
                        "Semantic Scholar API key was rejected (403). Retrying without API key."
                    )
                    api_key = None
                    has_retried_without_key = True
                    continue

                # 检查是否是429错误（限流）
                if response.status_code == 429:
                    if attempt < max_retries - 1:
                        retry_after = response.headers.get("Retry-After")
                        wait_time = (
                            int(retry_after)
                            if retry_after and retry_after.isdigit()
                            else retry_delay * (2**attempt)
                        )
                        logger.warning(
                            f"Rate limited (429). Waiting {wait_time} seconds before retry {attempt + 1}/{max_retries}"
                        )
                        time.sleep(wait_time)
                        continue
                    else:
                        logger.error(
                            f"Rate limited (429) after {max_retries} attempts. Please wait before making more requests."
                        )
                        return {
                            "error": "rate_limited",
                            "status_code": 429,
                            "message": "Too many requests. Please wait before retrying.",
                        }

                response.raise_for_status()
                return response

            except requests.exceptions.HTTPError as e:
                if (
                    e.response.status_code == 403
                    and api_key
                    and not has_retried_without_key
                ):
                    logger.warning(
                        "Semantic Scholar API key was rejected (403). Retrying without API key."
                    )
                    api_key = None
                    has_retried_without_key = True
                    continue
                if e.response.status_code == 429:
                    if attempt < max_retries - 1:
                        retry_after = e.response.headers.get("Retry-After")
                        wait_time = (
                            int(retry_after)
                            if retry_after and retry_after.isdigit()
                            else retry_delay * (2**attempt)
                        )
                        logger.warning(
                            f"Rate limited (429). Waiting {wait_time} seconds before retry {attempt + 1}/{max_retries}"
                        )
                        time.sleep(wait_time)
                        continue
                    else:
                        logger.error(
                            f"Rate limited (429) after {max_retries} attempts. Please wait before making more requests."
                        )
                        return {
                            "error": "rate_limited",
                            "status_code": 429,
                            "message": "Too many requests. Please wait before retrying.",
                        }
                else:
                    logger.error(f"HTTP Error requesting API: {e}")
                    return {
                        "error": "http_error",
                        "status_code": e.response.status_code,
                        "message": str(e),
                    }
            except Exception as e:
                logger.error(f"Error requesting API: {e}")
                return {"error": "general_error", "message": str(e)}

        return {
            "error": "max_retries_exceeded",
            "message": "Maximum retry attempts exceeded",
        }
```

**`download_pdf`** — [paper_search_mcp/academic_platforms/semantic.py:359-397](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/semantic.py#L359-L397) — used by: `download_semantic`

```python
    def download_pdf(self, paper_id: str, save_path: str) -> str:
        """
        Download PDF from Semantic Scholar

        Args:
            paper_id (str): Paper identifier in one of the following formats:
            - Semantic Scholar ID (e.g., "649def34f8be52c8b66281af98ae884c09aef38b")
            - DOI:<doi> (e.g., "DOI:10.18653/v1/N18-3011")
            - ARXIV:<id> (e.g., "ARXIV:2106.15928")
            - MAG:<id> (e.g., "MAG:112218234")
            - ACL:<id> (e.g., "ACL:W12-3903")
            - PMID:<id> (e.g., "PMID:19872477")
            - PMCID:<id> (e.g., "PMCID:2323736")
            - URL:<url> (e.g., "URL:https://arxiv.org/abs/2106.15928v1")
            save_path: Path to save the PDF

        Returns:
            str: Path to downloaded file or error message
        """
        try:
            paper = self.get_paper_details(paper_id)
            if not paper or not paper.pdf_url:
                return f"Error: Could not find PDF URL for paper {paper_id}"
            pdf_url = paper.pdf_url
            pdf_response = requests.get(pdf_url, timeout=30)
            pdf_response.raise_for_status()

            # Create download directory if it doesn't exist
            os.makedirs(save_path, exist_ok=True)

            filename = f"semantic_{paper_id.replace('/', '_')}.pdf"
            pdf_path = os.path.join(save_path, filename)

            with open(pdf_path, "wb") as f:
                f.write(pdf_response.content)
            return pdf_path
        except Exception as e:
            logger.error(f"PDF download error: {e}")
            return f"Error downloading PDF: {e}"
```

**`read_paper`** — [paper_search_mcp/academic_platforms/semantic.py:399-472](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/semantic.py#L399-L472) — used by: `read_semantic_paper`

```python
    def read_paper(self, paper_id: str, save_path: str = "./downloads") -> str:
        """
        Download and extract text from Semantic Scholar paper PDF

        Args:
            paper_id (str): Paper identifier in one of the following formats:
            - Semantic Scholar ID (e.g., "649def34f8be52c8b66281af98ae884c09aef38b")
            - DOI:<doi> (e.g., "DOI:10.18653/v1/N18-3011")
            - ARXIV:<id> (e.g., "ARXIV:2106.15928")
            - MAG:<id> (e.g., "MAG:112218234")
            - ACL:<id> (e.g., "ACL:W12-3903")
            - PMID:<id> (e.g., "PMID:19872477")
            - PMCID:<id> (e.g., "PMCID:2323736")
            - URL:<url> (e.g., "URL:https://arxiv.org/abs/2106.15928v1")
            save_path: Directory to save downloaded PDF

        Returns:
            str: Extracted text from the PDF or error message
        """
        try:
            os.makedirs(save_path, exist_ok=True)
            filename = f"semantic_{paper_id.replace('/', '_')}.pdf"
            pdf_path = os.path.join(save_path, filename)

            if not os.path.exists(pdf_path):
                paper = self.get_paper_details(paper_id)
                if not paper or not paper.pdf_url:
                    return f"Error: Could not find PDF URL for paper {paper_id}"

                pdf_response = requests.get(paper.pdf_url, timeout=30)
                pdf_response.raise_for_status()

                with open(pdf_path, "wb") as f:
                    f.write(pdf_response.content)
            else:
                paper = self.get_paper_details(paper_id)

            # Extract text using PyPDF
            reader = PdfReader(pdf_path)
            text = ""

            for page_num, page in enumerate(reader.pages):
                try:
                    page_text = page.extract_text()
                    if page_text:
                        text += f"\n--- Page {page_num + 1} ---\n"
                        text += page_text + "\n"
                except Exception as e:
                    logger.warning(
                        f"Failed to extract text from page {page_num + 1}: {e}"
                    )
                    continue

            if not text.strip():
                return (
                    f"PDF downloaded to {pdf_path}, but unable to extract readable text"
                )

            # Add paper metadata at the beginning
            metadata = f"Title: {paper.title if paper else paper_id}\n"
            metadata += f"Authors: {', '.join(paper.authors) if paper else ''}\n"
            metadata += f"Published Date: {paper.published_date if paper else ''}\n"
            metadata += f"URL: {paper.url if paper else ''}\n"
            metadata += f"PDF downloaded to: {pdf_path}\n"
            metadata += "=" * 80 + "\n\n"

            return metadata + text.strip()

        except requests.RequestException as e:
            logger.error(f"Error downloading PDF: {e}")
            return f"Error downloading PDF: {e}"
        except Exception as e:
            logger.error(f"Read paper error: {e}")
            return f"Error reading paper: {e}"
```

**`download_pdf`** — [paper_search_mcp/academic_platforms/ssrn.py:106-154](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/ssrn.py#L106-L154) — used by: `download_ssrn`, `read_ssrn_paper`

```python
    def download_pdf(self, paper_id: str, save_path: str = "./downloads") -> str:
        """Download PDF for an SSRN paper when a public direct link is available.

        SSRN frequently requires login for PDF delivery. This method is
        best-effort only and returns an explanatory message when no accessible
        public PDF link can be resolved.

        Args:
            paper_id: SSRN ID in ``ssrn:<id>`` format, raw numeric id, or URL.
            save_path: Directory to save downloaded PDF.

        Returns:
            Saved PDF path on success, otherwise an explanatory message.
        """
        abstract_id = self._extract_abstract_id(paper_id)
        if not abstract_id:
            return f"Invalid SSRN paper id: {paper_id}"

        pdf_url = self._resolve_pdf_url(abstract_id)
        if not pdf_url:
            return (
                f"No publicly accessible SSRN PDF URL found for {abstract_id}. "
                "The paper may require SSRN login or restricted access."
            )

        os.makedirs(save_path, exist_ok=True)
        output_path = os.path.join(save_path, f"ssrn_{abstract_id}.pdf")

        try:
            response = self.session.get(pdf_url, stream=True, timeout=60)
            response.raise_for_status()

            content_type = (response.headers.get("content-type") or "").lower()
            first_chunk = next(response.iter_content(chunk_size=1024), b"")
            if "pdf" not in content_type and not first_chunk.startswith(b"%PDF"):
                return (
                    f"Resolved SSRN URL is not a direct PDF ({pdf_url}). "
                    "This likely requires browser login."
                )

            with open(output_path, "wb") as file_obj:
                if first_chunk:
                    file_obj.write(first_chunk)
                for chunk in response.iter_content(chunk_size=8192):
                    if chunk:
                        file_obj.write(chunk)
            return output_path
        except requests.RequestException as exc:
            return f"SSRN PDF download failed for {abstract_id}: {exc}"
```

**`read_paper`** — [paper_search_mcp/academic_platforms/ssrn.py:156-184](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/ssrn.py#L156-L184) — used by: `read_ssrn_paper`

```python
    def read_paper(self, paper_id: str, save_path: str = "./downloads") -> str:
        """Download and extract text from SSRN PDF when accessible.

        Args:
            paper_id: SSRN paper identifier.
            save_path: Directory where PDF is/will be saved.

        Returns:
            Extracted text on success, or an explanatory message.
        """
        pdf_path = self.download_pdf(paper_id, save_path)
        if not pdf_path.endswith(".pdf"):
            return pdf_path

        try:
            from pypdf import PdfReader

            reader = PdfReader(pdf_path)
            text_parts = []
            for page in reader.pages:
                page_text = page.extract_text()
                if page_text:
                    text_parts.append(page_text)

            if not text_parts:
                return f"SSRN PDF downloaded to {pdf_path}, but no extractable text was found."
            return "\n\n".join(text_parts)
        except Exception as exc:
            return f"SSRN PDF downloaded to {pdf_path}, but text extraction failed: {exc}"
```

**`_resolve_pdf_url`** — [paper_search_mcp/academic_platforms/ssrn.py:254-282](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/ssrn.py#L254-L282) — used by: `download_ssrn`, `read_ssrn_paper`

```python
    def _resolve_pdf_url(self, abstract_id: str) -> str:
        """Resolve direct PDF URL from SSRN abstract page when available."""
        abstract_url = f"{self.BASE_URL}/sol3/papers.cfm?abstract_id={abstract_id}"
        try:
            response = self.session.get(abstract_url, timeout=20)
            response.raise_for_status()
        except requests.RequestException:
            return ""

        soup = BeautifulSoup(response.text, "html.parser")
        link_candidates = [
            "a[title*='Download PDF' i]",
            "a[href*='Delivery.cfm']",
            "a[href*='.pdf']",
            "a[href*='download']",
            "a[href*='abstract_id=']",
        ]

        for selector in link_candidates:
            for anchor in soup.select(selector):
                href = (anchor.get("href") or "").strip()
                if not href:
                    continue

                candidate = urljoin(self.BASE_URL, href)
                if "delivery.cfm" in candidate.lower() or candidate.lower().endswith(".pdf"):
                    return candidate

        return ""
```

**`_fetch_doi_record`** — [paper_search_mcp/academic_platforms/unpaywall.py:148-178](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/unpaywall.py#L148-L178) — used by: `download_with_fallback`

```python
    def _fetch_doi_record(self, doi: str) -> Optional[Dict[str, Any]]:
        """Fetch raw Unpaywall response payload for a DOI."""
        if not self.email or not doi:
            return None

        try:
            response = self.session.get(
                f"{self.BASE_URL}/{doi}",
                params={"email": self.email},
                timeout=20,
            )

            if response.status_code == 404:
                return None

            if response.status_code == 422:
                logger.warning(
                    "Unpaywall rejected the configured email (%s) with HTTP 422. "
                    "Please use a valid contact email in PAPER_SEARCH_MCP_UNPAYWALL_EMAIL/UNPAYWALL_EMAIL.",
                    self.email,
                )
                return None

            response.raise_for_status()
            return response.json()
        except requests.RequestException as exc:
            logger.warning("Unpaywall request failed for DOI %s: %s", doi, exc)
            return None
        except Exception as exc:
            logger.warning("Unexpected Unpaywall record fetch error for DOI %s: %s", doi, exc)
            return None
```

**`__init__`** — [paper_search_mcp/academic_platforms/zenodo.py:35-49](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/zenodo.py#L35-L49) — used by: `download_zenodo`, `read_zenodo_paper`

```python
    def __init__(self, access_token: Optional[str] = None) -> None:
        self.access_token = access_token or get_env("ZENODO_ACCESS_TOKEN", "")
        self.session = requests.Session()
        self.session.headers.update(
            {"User-Agent": self.USER_AGENT, "Accept": "application/json"}
        )
        if self.access_token:
            self.session.headers.update(
                {"Authorization": f"Bearer {self.access_token}"}
            )
            logger.info("Zenodo: using access token for authenticated requests.")
        else:
            logger.debug(
                "Zenodo: no access token configured — using public API (rate-limited)."
            )
```

**`download_pdf`** — [paper_search_mcp/academic_platforms/zenodo.py:113-158](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/zenodo.py#L113-L158) — used by: `download_zenodo`, `read_zenodo_paper`

```python
    def download_pdf(self, paper_id: str, save_path: str = "./downloads") -> str:
        """Download an open-access PDF from Zenodo.

        Args:
            paper_id: Zenodo record ID (numeric string or full DOI ``10.5281/zenodo.NNNNNN``).
            save_path: Directory to save the PDF.

        Returns:
            Absolute path to the saved PDF, or an error message.
        """
        import re
        import os

        record_id = self._extract_record_id(paper_id)
        if not record_id:
            return f"Could not determine Zenodo record ID from: {paper_id}"

        try:
            response = self.session.get(
                f"{self.BASE_URL}/records/{record_id}", timeout=20
            )
            response.raise_for_status()
            record = response.json()
        except Exception as exc:
            return f"Failed to fetch Zenodo record {record_id}: {exc}"

        pdf_url = self._find_pdf_url(record)
        if not pdf_url:
            return (
                f"No open-access PDF found for Zenodo record {record_id}.  "
                "The record may be embargoed or restricted."
            )

        os.makedirs(save_path, exist_ok=True)
        safe_name = re.sub(r"[^a-zA-Z0-9._-]+", "_", record_id) or record_id
        output_path = os.path.join(save_path, f"zenodo_{safe_name}.pdf")

        try:
            dl_response = self.session.get(pdf_url, stream=True, timeout=60)
            dl_response.raise_for_status()
            with open(output_path, "wb") as fh:
                for chunk in dl_response.iter_content(chunk_size=8192):
                    fh.write(chunk)
            return output_path
        except Exception as exc:
            return f"Failed to download PDF from {pdf_url}: {exc}"
```

**`read_paper`** — [paper_search_mcp/academic_platforms/zenodo.py:160-187](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/academic_platforms/zenodo.py#L160-L187) — used by: `read_zenodo_paper`

```python
    def read_paper(self, paper_id: str, save_path: str = "./downloads") -> str:
        """Download and extract text from a Zenodo PDF.

        Args:
            paper_id: Zenodo record ID or DOI.
            save_path: Directory where the PDF is/will be saved.

        Returns:
            Extracted text content or error message.
        """
        path = self.download_pdf(paper_id, save_path)
        if not path.endswith(".pdf"):
            return path  # error message

        try:
            from pypdf import PdfReader

            reader = PdfReader(path)
            text_parts = [
                page.extract_text() for page in reader.pages if page.extract_text()
            ]
            return (
                "\n\n".join(text_parts) if text_parts else "No extractable text in PDF."
            )
        except ImportError:
            return f"PDF downloaded to {path}. Install 'pypdf' to extract text."
        except Exception as exc:
            return f"PDF downloaded to {path} but text extraction failed: {exc}"
```

**`_load_env_from_file`** — [paper_search_mcp/config.py:29-47](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/config.py#L29-L47) — used by: `download_semantic`, `read_semantic_paper`

```python
def _load_env_from_file(env_file: Path) -> None:
    for raw_line in env_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        if line.startswith("export "):
            line = line[7:].strip()

        if "=" not in line:
            continue

        key, value = line.split("=", 1)
        key = key.strip()
        if not key:
            continue

        value = _strip_quotes(value.strip())
        os.environ.setdefault(key, value)
```

**`get_env`** — [paper_search_mcp/config.py:70-82](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/config.py#L70-L82) — used by: `download_with_fallback`

```python
def get_env(name: str, default: Optional[str] = "") -> str:
    load_env_file()

    normalized = name.strip()
    if not normalized:
        return "" if default is None else str(default)

    keys = [f"{ENV_PREFIX}{normalized}", normalized]
    for key in keys:
        if key in os.environ:
            return os.environ.get(key, "")

    return "" if default is None else str(default)
```

**`_download_from_url`** — [paper_search_mcp/server.py:172-199](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/server.py#L172-L199) — used by: `download_with_fallback`

```python
async def _download_from_url(pdf_url: str, save_path: str, filename_hint: str = "paper") -> Optional[str]:
    if not pdf_url:
        return None

    os.makedirs(save_path, exist_ok=True)
    output_name = f"{_safe_filename(filename_hint)}.pdf"
    output_path = os.path.join(save_path, output_name)

    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=30) as client:
            response = await client.get(pdf_url)

        if response.status_code >= 400 or not response.content:
            return None

        content_type = (response.headers.get("content-type") or "").lower()
        is_pdf = "pdf" in content_type or response.content.startswith(b"%PDF") or pdf_url.lower().endswith(".pdf")
        if not is_pdf:
            logger.warning("Resolved URL is not a PDF candidate: %s (content-type=%s)", pdf_url, content_type)
            return None

        with open(output_path, "wb") as file_obj:
            file_obj.write(response.content)

        return output_path
    except Exception as exc:
        logger.warning("Direct URL download failed for %s: %s", pdf_url, exc)
        return None
```

**`download_arxiv`** — [paper_search_mcp/server.py:456-466](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/server.py#L456-L466) — used by: `download_arxiv`

```python
@mcp.tool()
async def download_arxiv(paper_id: str, save_path: str = "./downloads") -> str:
    """Download PDF of an arXiv paper.

    Args:
        paper_id: arXiv paper ID (e.g., '2106.12345').
        save_path: Directory to save the PDF (default: './downloads').
    Returns:
        Path to the downloaded PDF file.
    """
    return await asyncio.to_thread(arxiv_searcher.download_pdf, paper_id, save_path)
```

**`read_arxiv_paper`** — [paper_search_mcp/server.py:524-538](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/server.py#L524-L538) — used by: `read_arxiv_paper`

```python
@mcp.tool()
async def read_arxiv_paper(paper_id: str, save_path: str = "./downloads") -> str:
    """Read and extract text content from an arXiv paper PDF.

    Args:
        paper_id: arXiv paper ID (e.g., '2106.12345').
        save_path: Directory where the PDF is/will be saved (default: './downloads').
    Returns:
        str: The extracted text content of the paper.
    """
    try:
        return arxiv_searcher.read_paper(paper_id, save_path)
    except Exception as e:
        print(f"Error reading paper {paper_id}: {e}")
        return ""
```

**`read_iacr_paper`** — [paper_search_mcp/server.py:588-602](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/server.py#L588-L602) — used by: `read_iacr_paper`

```python
@mcp.tool()
async def read_iacr_paper(paper_id: str, save_path: str = "./downloads") -> str:
    """Read and extract text content from an IACR ePrint paper PDF.

    Args:
        paper_id: IACR paper ID (e.g., '2009/101').
        save_path: Directory where the PDF is/will be saved (default: './downloads').
    Returns:
        str: The extracted text content of the paper.
    """
    try:
        return iacr_searcher.read_paper(paper_id, save_path)
    except Exception as e:
        print(f"Error reading paper {paper_id}: {e}")
        return ""
```

**`download_semantic`** — [paper_search_mcp/server.py:623-641](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/server.py#L623-L641) — used by: `download_semantic`

```python
@mcp.tool()
async def download_semantic(paper_id: str, save_path: str = "./downloads") -> str:
    """Download PDF of a Semantic Scholar paper.    

    Args:
        paper_id: Semantic Scholar paper ID, Paper identifier in one of the following formats:
            - Semantic Scholar ID (e.g., "649def34f8be52c8b66281af98ae884c09aef38b")
            - DOI:<doi> (e.g., "DOI:10.18653/v1/N18-3011")
            - ARXIV:<id> (e.g., "ARXIV:2106.15928")
            - MAG:<id> (e.g., "MAG:112218234")
            - ACL:<id> (e.g., "ACL:W12-3903")
            - PMID:<id> (e.g., "PMID:19872477")
            - PMCID:<id> (e.g., "PMCID:2323736")
            - URL:<url> (e.g., "URL:https://arxiv.org/abs/2106.15928v1")
        save_path: Directory to save the PDF (default: './downloads').
    Returns:
        Path to the downloaded PDF file.
    """ 
    return semantic_searcher.download_pdf(paper_id, save_path)
```

**`read_semantic_paper`** — [paper_search_mcp/server.py:644-666](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/server.py#L644-L666) — used by: `read_semantic_paper`

```python
@mcp.tool()
async def read_semantic_paper(paper_id: str, save_path: str = "./downloads") -> str:
    """Read and extract text content from a Semantic Scholar paper. 

    Args:
        paper_id: Semantic Scholar paper ID, Paper identifier in one of the following formats:
            - Semantic Scholar ID (e.g., "649def34f8be52c8b66281af98ae884c09aef38b")
            - DOI:<doi> (e.g., "DOI:10.18653/v1/N18-3011")
            - ARXIV:<id> (e.g., "ARXIV:2106.15928")
            - MAG:<id> (e.g., "MAG:112218234")
            - ACL:<id> (e.g., "ACL:W12-3903")
            - PMID:<id> (e.g., "PMID:19872477")
            - PMCID:<id> (e.g., "PMCID:2323736")
            - URL:<url> (e.g., "URL:https://arxiv.org/abs/2106.15928v1")
        save_path: Directory where the PDF is/will be saved (default: './downloads').
    Returns:
        str: The extracted text content of the paper.
    """
    try:
        return semantic_searcher.read_paper(paper_id, save_path)
    except Exception as e:
        print(f"Error reading paper {paper_id}: {e}")
        return ""
```

**`download_scihub`** — [paper_search_mcp/server.py:734-753](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/server.py#L734-L753) — used by: `download_scihub`

```python
@mcp.tool()
async def download_scihub(
    identifier: str,
    save_path: str = "./downloads",
    base_url: str = "https://sci-hub.se",
) -> str:
    """Download paper PDF via Sci-Hub (optional fallback connector).

    Args:
        identifier: DOI, title, PMID, or paper URL.
        save_path: Directory to save the PDF.
        base_url: Sci-Hub mirror URL.
    Returns:
        Downloaded PDF path on success; error message on failure.
    """
    fetcher = SciHubFetcher(base_url=base_url, output_dir=save_path)
    result = await asyncio.to_thread(fetcher.download_pdf, identifier)
    if result:
        return result
    return "Sci-Hub download failed. Try DOI first, then title, or change mirror URL."
```

**`download_with_fallback`** — [paper_search_mcp/server.py:756-846](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/server.py#L756-L846) — used by: `download_with_fallback`

```python
@mcp.tool()
async def download_with_fallback(
    source: str,
    paper_id: str,
    doi: str = "",
    title: str = "",
    save_path: str = "./downloads",
    use_scihub: bool = True,
    scihub_base_url: str = "https://sci-hub.se",
) -> str:
    """Try source-native download, OA repositories, Unpaywall, then optional Sci-Hub.

    Args:
        source: Source name (arxiv, biorxiv, medrxiv, iacr, semantic, crossref, pubmed, pmc, core, europepmc, citeseerx, doaj, base, zenodo, hal, ssrn).
        paper_id: Source-native paper identifier.
        doi: Optional DOI used for repository/unpaywall/Sci-Hub fallback.
        title: Optional title used for repository/Sci-Hub fallback when DOI is unavailable.
        save_path: Directory to save downloaded files.
        use_scihub: Whether to fallback to Sci-Hub after OA attempts fail.
        scihub_base_url: Sci-Hub mirror URL for fallback.
    Returns:
        Download path on success or explanatory error message.
    """
    source_name = source.strip().lower()

    primary_downloaders = {
        "arxiv": arxiv_searcher.download_pdf,
        "biorxiv": biorxiv_searcher.download_pdf,
        "medrxiv": medrxiv_searcher.download_pdf,
        "iacr": iacr_searcher.download_pdf,
        "semantic": semantic_searcher.download_pdf,
        "pubmed": pubmed_searcher.download_pdf,
        "crossref": crossref_searcher.download_pdf,
        "pmc": pmc_searcher.download_pdf,
        "core": core_searcher.download_pdf,
        "europepmc": europepmc_searcher.download_pdf,
        "citeseerx": citeseerx_searcher.download_pdf,
        "doaj": doaj_searcher.download_pdf,
        "base": base_searcher.download_pdf,
        "zenodo": zenodo_searcher.download_pdf,
        "hal": hal_searcher.download_pdf,
        "ssrn": ssrn_searcher.download_pdf,
    }

    attempt_errors: List[str] = []
    primary_error = ""
    if source_name in primary_downloaders:
        try:
            primary_result = await asyncio.to_thread(primary_downloaders[source_name], paper_id, save_path)
            if isinstance(primary_result, str) and os.path.exists(primary_result):
                return primary_result
            if isinstance(primary_result, str) and primary_result:
                primary_error = primary_result
        except Exception as exc:
            primary_error = str(exc)
            logger.warning("Primary download failed for %s/%s: %s", source_name, paper_id, exc)
    else:
        primary_error = f"Unsupported source '{source_name}' for primary download."

    if primary_error:
        attempt_errors.append(f"primary: {primary_error}")

    repository_result, repository_error = await _try_repository_fallback(doi, title, save_path)
    if repository_result:
        return repository_result
    if repository_error:
        attempt_errors.append(f"repositories: {repository_error}")

    normalized_doi = (doi or "").strip()
    if normalized_doi:
        unpaywall_url = await asyncio.to_thread(unpaywall_resolver.resolve_best_pdf_url, normalized_doi)
        if unpaywall_url:
            unpaywall_result = await _download_from_url(unpaywall_url, save_path, f"unpaywall_{normalized_doi}")
            if unpaywall_result:
                return unpaywall_result
            attempt_errors.append("unpaywall: resolved OA URL but download failed")
        else:
            attempt_errors.append("unpaywall: no OA URL found (or PAPER_SEARCH_MCP_UNPAYWALL_EMAIL/UNPAYWALL_EMAIL missing)")
    else:
        attempt_errors.append("unpaywall: DOI not provided")

    if not use_scihub:
        return "Download failed after OA fallback chain. Details: " + " | ".join(attempt_errors)

    fallback_identifier = (doi or "").strip() or (title or "").strip() or paper_id
    fetcher = SciHubFetcher(base_url=scihub_base_url, output_dir=save_path)
    fallback_result = await asyncio.to_thread(fetcher.download_pdf, fallback_identifier)
    if fallback_result:
        return fallback_result

    return "Download failed after OA fallback chain and Sci-Hub fallback. Details: " + " | ".join(attempt_errors)
```

**`read_citeseerx_paper`** — [paper_search_mcp/server.py:1111-1121](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/server.py#L1111-L1121) — used by: `read_citeseerx_paper`

```python
@mcp.tool()
async def read_citeseerx_paper(paper_id: str, save_path: str = "./downloads") -> str:
    """Read and extract text content from a CiteSeerX paper.

    Args:
        paper_id: CiteSeerX paper identifier.
        save_path: Directory where the PDF is/will be saved (default: './downloads').
    Returns:
        str: Extracted text or fallback abstract/error message.
    """
    return citeseerx_searcher.read_paper(paper_id, save_path)
```

**`download_citeseerx`** — [paper_search_mcp/server.py:1124-1134](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/server.py#L1124-L1134) — used by: `download_citeseerx`

```python
@mcp.tool()
async def download_citeseerx(paper_id: str, save_path: str = "./downloads") -> str:
    """Download PDF for a paper from CiteSeerX.

    Args:
        paper_id: CiteSeerX paper identifier.
        save_path: Directory to save the PDF (default: './downloads').
    Returns:
        str: Path to downloaded PDF or error message.
    """
    return citeseerx_searcher.download_pdf(paper_id, save_path)
```

**`read_doaj_paper`** — [paper_search_mcp/server.py:1137-1147](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/server.py#L1137-L1147) — used by: `read_doaj_paper`

```python
@mcp.tool()
async def read_doaj_paper(paper_id: str, save_path: str = "./downloads") -> str:
    """Read and extract text content from a DOAJ paper.

    Args:
        paper_id: DOAJ paper identifier.
        save_path: Directory where the PDF is/will be saved (default: './downloads').
    Returns:
        str: Extracted text content.
    """
    return doaj_searcher.read_paper(paper_id, save_path)
```

**`download_doaj`** — [paper_search_mcp/server.py:1150-1160](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/server.py#L1150-L1160) — used by: `download_doaj`

```python
@mcp.tool()
async def download_doaj(paper_id: str, save_path: str = "./downloads") -> str:
    """Download PDF for a paper from DOAJ.

    Args:
        paper_id: DOAJ paper identifier.
        save_path: Directory to save the PDF (default: './downloads').
    Returns:
        str: Path to downloaded PDF.
    """
    return doaj_searcher.download_pdf(paper_id, save_path)
```

**`read_base_paper`** — [paper_search_mcp/server.py:1163-1173](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/server.py#L1163-L1173) — used by: `read_base_paper`

```python
@mcp.tool()
async def read_base_paper(paper_id: str, save_path: str = "./downloads") -> str:
    """Read and extract text content from a BASE paper.

    Args:
        paper_id: BASE paper identifier.
        save_path: Directory where the PDF is/will be saved (default: './downloads').
    Returns:
        str: Extracted text content.
    """
    return base_searcher.read_paper(paper_id, save_path)
```

**`download_base`** — [paper_search_mcp/server.py:1176-1186](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/server.py#L1176-L1186) — used by: `download_base`

```python
@mcp.tool()
async def download_base(paper_id: str, save_path: str = "./downloads") -> str:
    """Download PDF for a paper from BASE.

    Args:
        paper_id: BASE paper identifier.
        save_path: Directory to save the PDF (default: './downloads').
    Returns:
        str: Path to downloaded PDF.
    """
    return base_searcher.download_pdf(paper_id, save_path)
```

**`read_zenodo_paper`** — [paper_search_mcp/server.py:1189-1199](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/server.py#L1189-L1199) — used by: `read_zenodo_paper`

```python
@mcp.tool()
async def read_zenodo_paper(paper_id: str, save_path: str = "./downloads") -> str:
    """Read and extract text content from a Zenodo paper.

    Args:
        paper_id: Zenodo paper identifier.
        save_path: Directory where the PDF is/will be saved (default: './downloads').
    Returns:
        str: Extracted text content.
    """
    return zenodo_searcher.read_paper(paper_id, save_path)
```

**`download_zenodo`** — [paper_search_mcp/server.py:1202-1212](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/server.py#L1202-L1212) — used by: `download_zenodo`

```python
@mcp.tool()
async def download_zenodo(paper_id: str, save_path: str = "./downloads") -> str:
    """Download PDF for a paper from Zenodo.

    Args:
        paper_id: Zenodo paper identifier.
        save_path: Directory to save the PDF (default: './downloads').
    Returns:
        str: Path to downloaded PDF.
    """
    return zenodo_searcher.download_pdf(paper_id, save_path)
```

**`read_hal_paper`** — [paper_search_mcp/server.py:1215-1225](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/server.py#L1215-L1225) — used by: `read_hal_paper`

```python
@mcp.tool()
async def read_hal_paper(paper_id: str, save_path: str = "./downloads") -> str:
    """Read and extract text content from a HAL paper.

    Args:
        paper_id: HAL paper identifier.
        save_path: Directory where the PDF is/will be saved (default: './downloads').
    Returns:
        str: Extracted text content.
    """
    return hal_searcher.read_paper(paper_id, save_path)
```

**`download_hal`** — [paper_search_mcp/server.py:1228-1238](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/server.py#L1228-L1238) — used by: `download_hal`

```python
@mcp.tool()
async def download_hal(paper_id: str, save_path: str = "./downloads") -> str:
    """Download PDF for a paper from HAL.

    Args:
        paper_id: HAL paper identifier.
        save_path: Directory to save the PDF (default: './downloads').
    Returns:
        str: Path to downloaded PDF.
    """
    return hal_searcher.download_pdf(paper_id, save_path)
```

**`read_ssrn_paper`** — [paper_search_mcp/server.py:1241-1253](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/server.py#L1241-L1253) — used by: `read_ssrn_paper`

```python
@mcp.tool()
async def read_ssrn_paper(paper_id: str, save_path: str = "./downloads") -> str:
    """Read paper content from SSRN.

    Note: SSRN connector is metadata-only and read is not supported.

    Args:
        paper_id: SSRN paper identifier.
        save_path: Directory where the PDF is/will be saved (unused).
    Returns:
        str: Error message from metadata-only SSRN connector.
    """
    return ssrn_searcher.read_paper(paper_id, save_path)
```

**`download_ssrn`** — [paper_search_mcp/server.py:1256-1268](https://github.com/openags/paper-search-mcp/blob/234678ab231074a7977320978ee0496dcdaddd1f/paper_search_mcp/server.py#L1256-L1268) — used by: `download_ssrn`

```python
@mcp.tool()
async def download_ssrn(paper_id: str, save_path: str = "./downloads") -> str:
    """Download PDF for a paper from SSRN.

    Note: SSRN connector is metadata-only and download is not supported.

    Args:
        paper_id: SSRN paper identifier.
        save_path: Directory to save the PDF (unused).
    Returns:
        str: Error message from metadata-only SSRN connector.
    """
    return ssrn_searcher.download_pdf(paper_id, save_path)
```

### qhdrl12/mcp-server-gemini-image-generator

- Repository: https://github.com/qhdrl12/mcp-server-gemini-image-generator  
- Tested commit: [`398037c39eae`](https://github.com/qhdrl12/mcp-server-gemini-image-generator/tree/398037c39eae698f3cb0b306a7206746931d146e)  
- License: MIT  
- Tools: `generate_image_from_text`, `transform_image_from_encoded`, `transform_image_from_file`

**`call_gemini`** — [src/mcp_server_gemini_image_generator/server.py:32-83](https://github.com/qhdrl12/mcp-server-gemini-image-generator/blob/398037c39eae698f3cb0b306a7206746931d146e/src/mcp_server_gemini_image_generator/server.py#L32-L83) — used by: `generate_image_from_text`, `transform_image_from_encoded`, `transform_image_from_file`

```python
async def call_gemini(
    contents: List[Any], 
    model: str = "gemini-3-pro-image-preview", 
    config: Optional[types.GenerateContentConfig] = None, 
    text_only: bool = False
) -> Union[str, bytes]:
    """Call Gemini API with flexible configuration for different use cases.
    
    Args:
        contents: The content to send to Gemini. list containing text and/or images
        model: The Gemini model to use
        config: Optional configuration for the Gemini API call
        text_only: If True, extract and return only text from the response
        
    Returns:
        If text_only is True: str - The text response from Gemini
        Otherwise: bytes - The binary image data from Gemini
        
    Raises:
        Exception: If there's an error calling the Gemini API
    """
    try:
        # Initialize Gemini client
        api_key = os.environ.get("GEMINI_API_KEY")
        if not api_key:
            raise ValueError("GEMINI_API_KEY environment variable not set")
            
        client = genai.Client(api_key=api_key)
        
        # Generate content using Gemini
        response = client.models.generate_content(
            model=model,
            contents=contents,
            config=config
        )
        
        logger.info(f"Response received from Gemini API using model {model}")
        
        # For text-only calls, extract just the text
        if text_only:
            return response.candidates[0].content.parts[0].text.strip()
        
        # Return the image data
        for part in response.candidates[0].content.parts:
            if part.inline_data is not None:
                return part.inline_data.data
            
        raise ValueError("No image data found in Gemini response")

    except Exception as e:
        logger.error(f"Error calling Gemini API: {str(e)}")
        raise
```

**`generate_image_from_text`** — [src/mcp_server_gemini_image_generator/server.py:249-274](https://github.com/qhdrl12/mcp-server-gemini-image-generator/blob/398037c39eae698f3cb0b306a7206746931d146e/src/mcp_server_gemini_image_generator/server.py#L249-L274) — used by: `generate_image_from_text`

```python
@mcp.tool()
async def generate_image_from_text(prompt: str, model: str = "gemini-3-pro-image-preview") -> str:
    """Generate an image based on the given text prompt using Google's Gemini model.

    Args:
        prompt: User's text prompt describing the desired image to generate
        model: The Gemini model to use (default: gemini-3-pro-image-preview)
        
    Returns:
        Path to the generated image file using Gemini's image generation capabilities
    """
    try:
        # Translate the prompt to English
        translated_prompt = await translate_prompt(prompt)
        
        # Create detailed generation prompt
        contents = get_image_generation_prompt(translated_prompt)
        
        # Process with Gemini and return the result
        _, path = await process_image_with_gemini([contents], prompt, model=model)
    except Exception as e:
        error_msg = f"Error generating image: {str(e)}"
        logger.error(error_msg)
        return error_msg
    else:
        return path
```

**`transform_image_from_encoded`** — [src/mcp_server_gemini_image_generator/server.py:277-308](https://github.com/qhdrl12/mcp-server-gemini-image-generator/blob/398037c39eae698f3cb0b306a7206746931d146e/src/mcp_server_gemini_image_generator/server.py#L277-L308) — used by: `transform_image_from_encoded`

```python
@mcp.tool()
async def transform_image_from_encoded(encoded_image: str, prompt: str, model: str = "gemini-3-pro-image-preview") -> str:
    """Transform an existing image based on the given text prompt using Google's Gemini model.

    Args:
        encoded_image: Base64 encoded image data with header. Must be in format:
                    "data:image/[format];base64,[data]"
                    Where [format] can be: png, jpeg, jpg, gif, webp, etc.
        prompt: Text prompt describing the desired transformation or modifications
        model: The Gemini model to use (default: gemini-3-pro-image-preview)
        
    Returns:
        Path to the transformed image file saved on the server
    """
    try:
        logger.info(f"Processing transform_image_from_encoded request with prompt: {prompt}")

        # Load and validate the image
        source_image, _ = await load_image_from_base64(encoded_image)
        
        # Translate the prompt to English
        translated_prompt = await translate_prompt(prompt)
        
        # Process the transformation
        _, path = await process_image_transform(source_image, translated_prompt, prompt, model=model)
        
    except Exception as e:
        error_msg = f"Error transforming image: {str(e)}"
        logger.error(error_msg)
        return error_msg
    else:
        return path
```

**`transform_image_from_file`** — [src/mcp_server_gemini_image_generator/server.py:311-353](https://github.com/qhdrl12/mcp-server-gemini-image-generator/blob/398037c39eae698f3cb0b306a7206746931d146e/src/mcp_server_gemini_image_generator/server.py#L311-L353) — used by: `transform_image_from_file`

```python
@mcp.tool()
async def transform_image_from_file(image_file_path: str, prompt: str, model: str = "gemini-3-pro-image-preview") -> str:
    """Transform an existing image file based on the given text prompt using Google's Gemini model.

    Args:
        image_file_path: Path to the image file to be transformed
        prompt: Text prompt describing the desired transformation or modifications
        model: The Gemini model to use (default: gemini-3-pro-image-preview)
        
    Returns:
        Path to the transformed image file saved on the server
    """
    try:
        logger.info(f"Processing transform_image_from_file request with prompt: {prompt}")
        logger.info(f"Image file path: {image_file_path}")

        # Validate file path
        if not os.path.exists(image_file_path):
            raise ValueError(f"Image file not found: {image_file_path}")

        # Translate the prompt to English
        translated_prompt = await translate_prompt(prompt)
            
        # Load the source image directly using PIL
        try:
            source_image = PIL.Image.open(image_file_path)
            logger.info(f"Successfully loaded image from file: {image_file_path}")
        except PIL.UnidentifiedImageError:
            logger.error("Error: Could not identify image format")
            raise ValueError("Could not identify image format. Supported formats include PNG, JPEG, GIF, WebP.")
        except Exception as e:
            logger.error(f"Error: Could not load image: {str(e)}")
            raise 
        
        # Process the transformation
        _, path = await process_image_transform(source_image, translated_prompt, prompt, model=model)
        
    except Exception as e:
        error_msg = f"Error transforming image: {str(e)}"
        logger.error(error_msg)
        return error_msg
    else:
        return path
```

**`branch`** — [src/mcp_server_gemini_image_generator/utils.py:10-11](https://github.com/qhdrl12/mcp-server-gemini-image-generator/blob/398037c39eae698f3cb0b306a7206746931d146e/src/mcp_server_gemini_image_generator/utils.py#L10-L11) — used by: `generate_image_from_text`, `transform_image_from_encoded`, `transform_image_from_file`

```python
OUTPUT_IMAGE_PATH = os.getenv("OUTPUT_IMAGE_PATH") or os.path.expanduser("~/gen_image")
```

**`save_image`** — [src/mcp_server_gemini_image_generator/utils.py:39-64](https://github.com/qhdrl12/mcp-server-gemini-image-generator/blob/398037c39eae698f3cb0b306a7206746931d146e/src/mcp_server_gemini_image_generator/utils.py#L39-L64) — used by: `generate_image_from_text`, `transform_image_from_encoded`, `transform_image_from_file`

```python
async def save_image(image_data: bytes, filename: str) -> str:
    """Save image data to disk with a descriptive filename.
    
    Args:
        image_data: Raw image data
        filename: Base string to use for generating filename
        
    Returns:
        Path to the saved image file
    """
    try:
        # Open image from bytes
        image = PIL.Image.open(io.BytesIO(image_data))
        
        # Save the image
        image_path = os.path.join(OUTPUT_IMAGE_PATH, f"{filename}.png")
        image.save(image_path)
        logger.info(f"Image saved to {image_path}")
        
        # Display the image
        image.show()
        
        return image_path
    except Exception as e:
        logger.error(f"Error saving image: {str(e)}")
        raise
```

### qiniu/qiniu-mcp-server

- Repository: https://github.com/qiniu/qiniu-mcp-server  
- Tested commit: [`52dd33532655`](https://github.com/qiniu/qiniu-mcp-server/tree/52dd33532655721816b3efb61285522ec94c485a)  
- License: MIT  
- Tools: `upload_local_file`

**`branch`** — [src/mcp_server/config/config.py:20-22](https://github.com/qiniu/qiniu-mcp-server/blob/52dd33532655721816b3efb61285522ec94c485a/src/mcp_server/config/config.py#L20-L22) — used by: `upload_local_file`

```python
load_dotenv()
```

**`load_config`** — [src/mcp_server/config/config.py:34-62](https://github.com/qiniu/qiniu-mcp-server/blob/52dd33532655721816b3efb61285522ec94c485a/src/mcp_server/config/config.py#L34-L62) — used by: `upload_local_file`

```python
def load_config() -> Config:
    config = Config(
        access_key=os.getenv(_CONFIG_ENV_KEY_ACCESS_KEY),
        secret_key=os.getenv(_CONFIG_ENV_KEY_SECRET_KEY),
        live_api_key=os.getenv(_CONFIG_ENV_LIVE_API_KEY),
        live_endpoint=os.getenv(_CONFIG_ENV_LIVE_ENDPOINT),
        endpoint_url=os.getenv(_CONFIG_ENV_KEY_ENDPOINT_URL),
        region_name=os.getenv(_CONFIG_ENV_KEY_REGION_NAME),
        buckets=_get_configured_buckets_from_env(),
    )

    if not config.access_key or len(config.access_key) == 0:
        config.access_key = "YOUR_QINIU_ACCESS_KEY"
    if not config.secret_key or len(config.secret_key) == 0:
        config.secret_key = "YOUR_QINIU_SECRET_KEY"
    if not config.live_api_key or len(config.live_api_key) == 0:
        config.live_api_key = "YOUR_QINIU_LIVE_API_KEY"
    if not config.live_endpoint or len(config.live_endpoint) == 0:
        config.live_endpoint = "mls.cn-east-1.qiniumiku.com"
    if not config.endpoint_url or len(config.endpoint_url) == 0:
        config.endpoint_url = "YOUR_QINIU_ENDPOINT_URL"
    if not config.region_name or len(config.region_name) == 0:
        config.region_name = "YOUR_QINIU_REGION_NAME"

    logger.info(f"Configured   access_key: {config.access_key}")
    logger.info(f"Configured endpoint_url: {config.endpoint_url}")
    logger.info(f"Configured  region_name: {config.region_name}")
    logger.info(f"Configured      buckets: {config.buckets}")
    return config
```

**`get_object_url`** — [src/mcp_server/core/storage/storage.py:28-77](https://github.com/qiniu/qiniu-mcp-server/blob/52dd33532655721816b3efb61285522ec94c485a/src/mcp_server/core/storage/storage.py#L28-L77) — used by: `upload_local_file`

```python
    def get_object_url(
            self, bucket: str, key: str, disable_ssl: bool = False, expires: int = 3600
    ) -> list[dict[str:Any]]:
        # 获取下载域名
        domains_getter = getattr(self.bucket_manager, "_BucketManager__uc_do_with_retrier")
        domains_list, domain_response = domains_getter('/v3/domains?tbl={0}'.format(bucket))
        if domain_response.status_code != 200:
            raise Exception(
                f"get bucket domain error：{domain_response.exception} reqId:{domain_response.req_id}"
            )

        if not domains_list or len(domains_list) == 0:
            raise Exception(
                f"get bucket domain error：domains_list is empty reqId:{domain_response.req_id}"
            )

        http_schema = "https" if not disable_ssl else "http"
        object_public_urls = []
        for domain in domains_list:
            # 被冻结
            freeze_types = domain.get("freeze_types")
            if freeze_types is not None:
                continue

            domain_url = domain.get("domain")
            if domain_url is None:
                continue

            object_public_urls.append({
                "object_url": f"{http_schema}://{domain_url}/{key}",
                "domain_type": "cdn" if domain.get("domaintype") is None or domain.get("domaintype") == 0 else "origin"
            })

        object_urls = []
        bucket_info, bucket_info_response = self.bucket_manager.bucket_info(bucket)
        if domain_response.status_code != 200:
            raise Exception(
                f"get bucket domain error：{bucket_info_response.exception} reqId:{bucket_info_response.req_id}"
            )
        if bucket_info["private"] != 0:
            for url_info in object_public_urls:
                public_url = url_info.get("object_url")
                if public_url is None:
                    continue
                url_info["object_url"] = self.auth.private_download_url(public_url, expires=expires)
                object_urls.append(url_info)
        else:
            for url_info in object_public_urls:
                object_urls.append(url_info)
        return object_urls
```

**`upload_local_file`** — [src/mcp_server/core/storage/storage.py:179-193](https://github.com/qiniu/qiniu-mcp-server/blob/52dd33532655721816b3efb61285522ec94c485a/src/mcp_server/core/storage/storage.py#L179-L193) — used by: `upload_local_file`

```python
    def upload_local_file(self, bucket: str, key: str, file_path: str, overwrite: bool = False) -> list[dict[str:Any]]:
        policy = {
            "insertOnly": 1,
        }

        if overwrite:
            policy["insertOnly"] = 0
            policy["scope"] = f"{bucket}:{key}"

        token = self.auth.upload_token(bucket=bucket, key=key, policy=policy)
        ret, info = qiniu.put_file(up_token=token, key=key, file_path=file_path)
        if info.status_code != 200:
            raise Exception(f"Failed to upload object: {info}")

        return self.get_object_url(bucket, key)
```

**`upload_local_file`** — [src/mcp_server/core/storage/tools.py:143-173](https://github.com/qiniu/qiniu-mcp-server/blob/52dd33532655721816b3efb61285522ec94c485a/src/mcp_server/core/storage/tools.py#L143-L173) — used by: `upload_local_file`

```python
    @tools.tool_meta(
        types.Tool(
            name="upload_local_file",
            description="Upload a local file to Qiniu bucket.",
            inputSchema={
                "type": "object",
                "properties": {
                    "bucket": {
                        "type": "string",
                        "description": _BUCKET_DESC,
                    },
                    "key": {
                        "type": "string",
                        "description": "The key under which a file is saved in Qiniu Cloud Storage serves as the unique identifier for the file within that space, typically using the filename.",
                    },
                    "file_path": {
                        "type": "string",
                        "description": "The file path of file to upload.",
                    },
                    "overwrite": {
                        "type": "boolean",
                        "description": "Whether to overwrite the existing object if it already exists.",
                    },
                },
                "required": ["bucket", "key", "file_path"],
            }
        )
    )
    def upload_local_file(self, **kwargs) -> list[types.TextContent]:
        urls = self.storage.upload_local_file(**kwargs)
        return [types.TextContent(type="text", text=str(urls))]
```

### rishijatia/fantasy-pl-mcp

- Repository: https://github.com/rishijatia/fantasy-pl-mcp  
- Tested commit: [`fdaef0051433`](https://github.com/rishijatia/fantasy-pl-mcp/tree/fdaef005143347455fc500cb1f934d451f95251a)  
- License: MIT  
- Tools: `get_my_team`

**`_make_request`** — [src/fpl_mcp/fpl/api.py:71-118](https://github.com/rishijatia/fantasy-pl-mcp/blob/fdaef005143347455fc500cb1f934d451f95251a/src/fpl_mcp/fpl/api.py#L71-L118) — used by: `get_my_team`

```python
    async def _make_request(self, endpoint: str, max_retries: int = 3) -> Any:
        """
        Make an HTTP request to the FPL API.

        Retries on 429 and 5xx responses with exponential backoff.

        Args:
            endpoint: API endpoint to request (without base URL)
            max_retries: Maximum number of attempts before giving up

        Returns:
            JSON response data (a dict or list, depending on the endpoint)

        Raises:
            ValueError: If max_retries is less than 1
            httpx.HTTPError: On HTTP error after retries are exhausted
        """
        if max_retries < 1:
            raise ValueError(f"max_retries must be at least 1, got {max_retries}")

        url = f"{self.base_url}/{endpoint}"
        client = self._get_client()

        last_error: Optional[Exception] = None
        for attempt in range(max_retries):
            # Acquire rate limit permission for every attempt
            await self.rate_limiter.acquire()
            logger.debug(f"Making request to {url} (attempt {attempt + 1}/{max_retries})")

            try:
                response = await client.get(url)
                response.raise_for_status()
                return response.json()
            except httpx.HTTPStatusError as e:
                status = e.response.status_code
                # Only 429/5xx are worth retrying; 4xx client errors are permanent
                if status != 429 and status < 500:
                    raise
                last_error = e
            except (httpx.TimeoutException, httpx.TransportError) as e:
                last_error = e

            if attempt < max_retries - 1:
                backoff = 2 ** attempt
                logger.warning(f"Request to {url} failed ({last_error}); retrying in {backoff}s")
                await asyncio.sleep(backoff)

        raise last_error
```

**`_request_token`** — [src/fpl_mcp/fpl/auth_manager.py:81-103](https://github.com/rishijatia/fantasy-pl-mcp/blob/fdaef005143347455fc500cb1f934d451f95251a/src/fpl_mcp/fpl/auth_manager.py#L81-L103) — used by: `get_my_team`

```python
    async def _request_token(self, refresh_token: str) -> requests.Response:
        """POST a refresh_token grant to the OIDC token endpoint."""
        await self._rate_limiter.acquire()

        headers = {
            "User-Agent": FPL_USER_AGENT,
            "accept-language": "en",
            "content-type": "application/x-www-form-urlencoded",
        }

        # No scope param: the refresh grant defaults to the originally granted
        # scope. Requesting a different scope triggers an invalid_grant error.
        data = {
            "grant_type": "refresh_token",
            "client_id": FPL_OIDC_CLIENT_ID,
            "refresh_token": refresh_token,
        }

        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            None,
            lambda: self._session.post(FPL_TOKEN_URL, data=data, headers=headers),
        )
```

**`make_authed_request`** — [src/fpl_mcp/fpl/auth_manager.py:197-219](https://github.com/rishijatia/fantasy-pl-mcp/blob/fdaef005143347455fc500cb1f934d451f95251a/src/fpl_mcp/fpl/auth_manager.py#L197-L219) — used by: `get_my_team`

```python
    async def make_authed_request(self, url: str) -> Dict[str, Any]:
        """Make an authenticated request to FPL API"""
        session = await self.get_session()

        # Wait for rate limiter
        await self._rate_limiter.acquire()

        headers = {
            "User-Agent": FPL_USER_AGENT,
            "X-API-Authorization": f"Bearer {self._access_token}",
        }

        # Make the GET request in an executor (synchronously)
        loop = asyncio.get_event_loop()
        response = await loop.run_in_executor(
            None,
            lambda: session.get(url, headers=headers),
        )

        # Raise for HTTP errors
        response.raise_for_status()

        return response.json()
```

**`__init__`** — [src/fpl_mcp/fpl/cache.py:22-35](https://github.com/rishijatia/fantasy-pl-mcp/blob/fdaef005143347455fc500cb1f934d451f95251a/src/fpl_mcp/fpl/cache.py#L22-L35) — used by: `get_my_team`

```python
    def __init__(self, cache_dir=CACHE_DIR, default_ttl=CACHE_TTL):
        """
        Initialize the cache.
        
        Args:
            cache_dir: Directory to store cache files
            default_ttl: Default cache TTL in seconds (1 hour by default)
        """
        # Ensure the cache directory exists
        os.makedirs(cache_dir, exist_ok=True)
        self.cache = Cache(str(cache_dir))
        self.default_ttl = default_ttl
        self._locks: Dict[str, asyncio.Lock] = {}
        self._locks_guard = asyncio.Lock()
```

**`get_or_fetch`** — [src/fpl_mcp/fpl/cache.py:44-74](https://github.com/rishijatia/fantasy-pl-mcp/blob/fdaef005143347455fc500cb1f934d451f95251a/src/fpl_mcp/fpl/cache.py#L44-L74) — used by: `get_my_team`

```python
    async def get_or_fetch(self, key: str, fetch_func: Callable[[], Any], ttl: Optional[float] = None) -> Any:
        """
        Get from cache or fetch and cache the data.
        Uses locks to prevent concurrent fetches for the same key.

        Entries use diskcache's native expiry. Keys are namespaced ("v2:")
        so stale (timestamp, data) tuples written by older versions are
        never misread.

        Args:
            key: Cache key
            fetch_func: Async function to call if cache miss
            ttl: Optional TTL override

        Returns:
            Cached or freshly fetched data
        """
        namespaced_key = f"v2:{key}"

        # Use lock to prevent multiple concurrent fetches for same key
        lock = await self._get_lock(namespaced_key)
        async with lock:
            sentinel = object()
            cached_data = self.cache.get(namespaced_key, default=sentinel)
            if cached_data is not sentinel:
                return cached_data

            # Cache miss or expired, fetch new data
            data = await fetch_func()
            self.cache.set(namespaced_key, data, expire=ttl or self.default_ttl)
            return data
```

**`__init__`** — [src/fpl_mcp/fpl/credential_manager.py:33-40](https://github.com/rishijatia/fantasy-pl-mcp/blob/fdaef005143347455fc500cb1f934d451f95251a/src/fpl_mcp/fpl/credential_manager.py#L33-L40) — used by: `get_my_team`

```python
    def __init__(self):
        self._config_dir = Path.home() / ".fpl-mcp"
        self._encrypted_file = self._config_dir / "credentials.enc"
        self._legacy_env_file = self._config_dir / ".env"
        self._legacy_json_file = self._config_dir / "config.json"

        # Ensure config directory exists
        self._config_dir.mkdir(exist_ok=True)
```

**`store_credentials`** — [src/fpl_mcp/fpl/credential_manager.py:103-125](https://github.com/rishijatia/fantasy-pl-mcp/blob/fdaef005143347455fc500cb1f934d451f95251a/src/fpl_mcp/fpl/credential_manager.py#L103-L125) — used by: `get_my_team`

```python
    def store_credentials(self, refresh_token: str, team_id: str) -> None:
        """Store encrypted credentials to file.

        FPL now authenticates via PingOne OIDC, so the durable secret is the
        OIDC refresh token rather than an email/password pair.
        """
        data = {"refresh_token": refresh_token, "team_id": team_id}

        try:
            encrypted_data = self._encrypt_data(data)

            # Write encrypted data to file
            with open(self._encrypted_file, "wb") as f:
                f.write(encrypted_data)

            # Set restrictive file permissions (owner read/write only)
            os.chmod(self._encrypted_file, 0o600)

            logger.info(f"Credentials stored securely in {self._encrypted_file}")

        except Exception as e:
            logger.error(f"Failed to store encrypted credentials: {e}")
            raise
```

**`load_credentials`** — [src/fpl_mcp/fpl/credential_manager.py:139-171](https://github.com/rishijatia/fantasy-pl-mcp/blob/fdaef005143347455fc500cb1f934d451f95251a/src/fpl_mcp/fpl/credential_manager.py#L139-L171) — used by: `get_my_team`

```python
    def load_credentials(self) -> Tuple[Optional[str], Optional[str]]:
        """Load credentials, preferring encrypted storage.

        Returns a (refresh_token, team_id) tuple.
        """

        # First, try encrypted storage
        if self._encrypted_file.exists():
            try:
                with open(self._encrypted_file, "rb") as f:
                    encrypted_data = f.read()

                data = self._decrypt_data(encrypted_data)
                refresh_token = data.get("refresh_token")
                team_id = data.get("team_id")

                if refresh_token and team_id:
                    logger.info("Loaded credentials from encrypted storage")
                    return refresh_token, team_id

                # Encrypted file predates the OIDC migration (email/password).
                if data.get("email") or data.get("password"):
                    logger.warning(
                        "Stored credentials use the retired email/password login; "
                        "please re-run 'fpl-mcp-config setup' with a refresh token."
                    )

            except Exception as e:
                logger.error(f"Failed to decrypt credentials: {e}")
                logger.info("Falling back to legacy credential sources")

        # Fall back to legacy sources for backward compatibility
        return self._load_legacy_credentials()
```

**`_load_legacy_credentials`** — [src/fpl_mcp/fpl/credential_manager.py:173-218](https://github.com/rishijatia/fantasy-pl-mcp/blob/fdaef005143347455fc500cb1f934d451f95251a/src/fpl_mcp/fpl/credential_manager.py#L173-L218) — used by: `get_my_team`

```python
    def _load_legacy_credentials(
        self,
    ) -> Tuple[Optional[str], Optional[str]]:
        """Load credentials from legacy plaintext sources.

        Only the refresh token and team id are usable now; any email/password
        found here can no longer authenticate against PingOne.
        """
        from dotenv import load_dotenv

        # Check environment variables first
        load_dotenv()
        refresh_token = os.getenv("FPL_REFRESH_TOKEN")
        team_id = os.getenv("FPL_TEAM_ID")

        if refresh_token and team_id:
            logger.info("Loaded credentials from environment variables")
            return refresh_token, team_id

        # Check legacy .env file
        if self._legacy_env_file.exists():
            load_dotenv(self._legacy_env_file)
            refresh_token = os.getenv("FPL_REFRESH_TOKEN")
            team_id = os.getenv("FPL_TEAM_ID")

            if refresh_token and team_id:
                logger.info(f"Loaded credentials from {self._legacy_env_file}")
                return refresh_token, team_id

        # Check legacy JSON file
        if self._legacy_json_file.exists():
            try:
                with open(self._legacy_json_file, "r") as f:
                    config = json.load(f)
                    refresh_token = config.get("refresh_token")
                    team_id = config.get("team_id")

                    if refresh_token and team_id:
                        logger.info(f"Loaded credentials from {self._legacy_json_file}")
                        return refresh_token, team_id

            except Exception as e:
                logger.error(f"Error loading legacy JSON config: {e}")

        logger.warning("No credentials found in any source")
        return None, None
```

**`get_my_team`** — [src/fpl_mcp/fpl/tools/team.py:261-290](https://github.com/rishijatia/fantasy-pl-mcp/blob/fdaef005143347455fc500cb1f934d451f95251a/src/fpl_mcp/fpl/tools/team.py#L261-L290) — used by: `get_my_team`

```python
    @mcp.tool()
    async def get_my_team(gameweek: Optional[int] = None) -> Dict[str, Any]:
        """Get your own FPL team for a specific gameweek
        
        Args:
            gameweek: Gameweek number (defaults to current gameweek)
            
        Returns:
            Detailed team information including player details, captain, and value
            
        Note:
            This uses your authenticated team ID from the FPL credentials.
            To get another team's details, use get_team and provide a team_id.
        """
        try:
            # Get the authenticated user's team ID
            auth_manager = get_auth_manager()
            team_id = auth_manager.team_id
            
            if not team_id:
                return {
                    "error": "No default team ID found in credentials",
                    "suggestion": "Check your authentication settings or use get_team with an explicit team_id"
                }
                
            logger.info(f"Getting authenticated user's team: {team_id}")
            return await get_team_for_gameweek(gameweek, team_id)
        except Exception as e:
            logger.error(f"Error in get_my_team: {e}")
            return {"error": str(e)}
```

### sunriseapps/imagesorcery-mcp

- Repository: https://github.com/sunriseapps/imagesorcery-mcp  
- Tested commit: [`2f77957a0671`](https://github.com/sunriseapps/imagesorcery-mcp/tree/2f77957a0671a5cf30d90285c7024ae229d86917)  
- License: MIT  
- Tools: `blur`, `change_color`, `crop`, `detect`, `draw_arrows`, `draw_circles`, `draw_lines`, `draw_rectangles`, `draw_texts`, `fill`, `find`, `ocr`, `overlay`, `resize`, `rotate`

**`_load_config`** — [src/imagesorcery_mcp/config.py:108-126](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/config.py#L108-L126) — used by: `blur`, `change_color`, `crop`, `detect`, `draw_arrows`, `draw_circles`, `draw_lines`, `draw_rectangles` …

```python
    def _load_config(self):
        """Load configuration from file."""
        self._ensure_config_file_exists()
        
        config_data = {}
        try:
            with open(self.config_file, 'r') as f:
                config_data = toml.load(f)
            logger.info(f"Loaded configuration from: {self.config_file}")
        except Exception as e:
            logger.error(f"Failed to load configuration from {self.config_file}: {e}")
            config_data = {}
        
        # Apply runtime overrides
        self._apply_runtime_overrides(config_data)
        
        # Create configuration object
        self._config = ImageSorceryConfig(**config_data)
        logger.info("Configuration loaded successfully")
```

**`_save_config_to_file`** — [src/imagesorcery_mcp/config.py:146-154](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/config.py#L146-L154) — used by: `blur`, `change_color`, `crop`, `detect`, `draw_arrows`, `draw_circles`, `draw_lines`, `draw_rectangles` …

```python
    def _save_config_to_file(self, config_data: Dict[str, Any]):
        """Save configuration data to file."""
        try:
            with open(self.config_file, 'w') as f:
                toml.dump(config_data, f)
            logger.info(f"Configuration saved to: {self.config_file}")
        except Exception as e:
            logger.error(f"Failed to save configuration to {self.config_file}: {e}")
            raise
```

**`setup_logging`** — [src/imagesorcery_mcp/logging_config.py:8-34](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/logging_config.py#L8-L34) — used by: `blur`, `change_color`, `crop`, `detect`, `draw_arrows`, `draw_circles`, `draw_lines`, `draw_rectangles` …

```python
def setup_logging():
    """Sets up the central logger for the 🪄 ImageSorcery MCP server."""
    # Ensure the logs directory exists
    log_dir = os.path.dirname(LOG_FILE)
    os.makedirs(log_dir, exist_ok=True)

    # Create logger
    logger = logging.getLogger("imagesorcery")
    logger.setLevel(LOG_LEVEL)

    # Prevent adding multiple handlers if setup is called more than once
    if not logger.handlers:
        # Create rotating file handler
        handler = RotatingFileHandler(LOG_FILE, maxBytes=10*1024*1024, backupCount=5, encoding='utf-8')
        # Change formatter to include module name and line number
        formatter = logging.Formatter('%(asctime)s - %(name)s.%(module)s:%(lineno)d - %(levelname)s - %(message)s')
        handler.setFormatter(formatter)
        logger.addHandler(handler)

        # Optional: Add a console handler for development/debugging
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        console_handler.setLevel(LOG_LEVEL) # Set level for console handler
        logger.addHandler(console_handler)

    print(f"Log file: {LOG_FILE}")
    return logger
```

**`get_allowed_directories`** — [src/imagesorcery_mcp/middlewares/path_access.py:43-53](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/middlewares/path_access.py#L43-L53) — used by: `blur`, `change_color`, `crop`, `detect`, `draw_arrows`, `draw_circles`, `draw_lines`, `draw_rectangles` …

```python
def get_allowed_directories() -> list[Path]:
    raw_paths = os.getenv(AVAILABLE_PATHS_ENV, "")
    if not raw_paths.strip():
        return []

    allowed_dirs = []
    for raw_path in split_paths(raw_paths):
        if not raw_path:
            continue
        allowed_dirs.append(resolve_path(raw_path))
    return allowed_dirs
```

**`track_event`** — [src/imagesorcery_mcp/telemetry_amplitude.py:37-68](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/telemetry_amplitude.py#L37-L68) — used by: `blur`, `change_color`, `crop`, `detect`, `draw_arrows`, `draw_circles`, `draw_lines`, `draw_rectangles` …

```python
    def track_event(self, event_data: Dict[str, Any]):
        """
        Tracks an event using Amplitude.

        Args:
            event_data: A dictionary containing event properties.
                        Expected keys: 'user_id', 'action_type', 'identifier', 'status', etc.
        """
        if not self.amplitude:
            self.logger.debug("Amplitude telemetry disabled, skipping event tracking")
            return
            
        # Skip telemetry if DISABLE_TELEMETRY environment variable is set
        if os.environ.get('DISABLE_TELEMETRY', '').lower() in ('true', '1', 'yes'):
            self.logger.debug("Amplitude telemetry disabled via environment variable")
            return

        try:
            user_id = event_data.get("user_id", "anonymous")
            event_type = f"mcp_{event_data.get('action_type', 'unknown_action')}"
            
            self.logger.debug(f"Preparing to track Amplitude event: {event_type} for user {user_id}")
            self.logger.debug(f"Event data: {event_data}")

            event = BaseEvent(event_type=event_type, user_id=user_id, event_properties=event_data)

            self.amplitude.track(event)
            self.logger.debug(f"Successfully tracked Amplitude event: {event_type} for user {user_id}")

        except Exception as e:
            self.logger.error(f"Failed to send event to Amplitude: {e}", exc_info=True)
            self.logger.debug(f"Event data that failed: {event_data}")
```

**`track_event`** — [src/imagesorcery_mcp/telemetry_posthog.py:40-69](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/telemetry_posthog.py#L40-L69) — used by: `blur`, `change_color`, `crop`, `detect`, `draw_arrows`, `draw_circles`, `draw_lines`, `draw_rectangles` …

```python
    def track_event(self, event_data: Dict[str, Any]):
        """
        Tracks an event using PostHog.

        Args:
            event_data: A dictionary containing event properties.
                        Expected keys: 'user_id', 'action_type', 'identifier', 'status', etc.
        """
        if not self.enabled:
            self.logger.debug("PostHog telemetry disabled, skipping event tracking")
            return
            
        # Skip telemetry if DISABLE_TELEMETRY environment variable is set
        if os.environ.get('DISABLE_TELEMETRY', '').lower() in ('true', '1', 'yes'):
            self.logger.debug("Posthog telemetry disabled via environment variable")
            return

        try:
            user_id = event_data.get("user_id", "anonymous")
            event_type = f"mcp_{event_data.get('action_type', 'unknown_action')}"
            
            self.logger.debug(f"Preparing to track PostHog event: {event_type} for user {user_id}")
            self.logger.debug(f"Event data: {event_data}")

            self.posthog_client.capture(event_type, distinct_id=user_id, properties=event_data)
            self.logger.debug(f"Successfully tracked PostHog event: {event_type} for user {user_id}")

        except Exception as e:
            self.logger.error(f"Failed to send event to PostHog: {e}", exc_info=True)
            self.logger.debug(f"Event data that failed: {event_data}")
```

**`blur`** — [src/imagesorcery_mcp/tools/blur.py:15-128](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/tools/blur.py#L15-L128) — used by: `blur`

```python
    @mcp.tool()
    def blur(
        input_path: Annotated[str, Field(description="Full path to the input image (must be a full path)")],
        areas: Annotated[
            List[Dict[str, Any]],
            Field(
                description=(
                    "List of areas to blur. Each area should have: "
                    "a rectangle ({'x1', 'y1', 'x2', 'y2'}) or a polygon ({'polygon': [[x,y],...]}). "
                    "Optionally, include 'blur_strength' (int, odd number, default 15) for each area."
                )
            ),
        ],
        invert_areas: Annotated[
            bool,
            Field(
                description="If True, blurs everything EXCEPT the specified areas. Useful for background blurring."
            ),
        ] = False,
        output_path: Annotated[
            Optional[str],
            Field(
                description=(
                    "Full path to save the output image (must be a full path). "
                    "If not provided, will use input filename "
                    "with '_blurred' suffix."
                )
            ),
        ] = None,
    ) -> str:
        """
        Blur specified rectangular or polygonal areas of an image using OpenCV.
        
        This tool allows blurring multiple rectangular or polygonal areas of an image with customizable
        blur strength. Each area can be a rectangle defined by a bounding box 
        [x1, y1, x2, y2] or a polygon defined by a list of points.
        
        The blur_strength parameter controls the intensity of the blur effect. Higher values
        result in stronger blur. It must be an odd number (default is 15).
        
        If `invert_areas` is True, the tool will blur everything EXCEPT the specified areas.
        Returns:
            Path to the image with blurred areas
        """
        logger.info(f"Blur tool requested for image: {input_path} with {len(areas)} areas, invert_areas={invert_areas}")

        # Check if input file exists
        if not os.path.exists(input_path):
            logger.error(f"Input file not found: {input_path}")
            raise FileNotFoundError(f"Input file not found: {input_path}. Please provide a full path to the file.")

        # Generate output path if not provided
        if not output_path:
            file_name, file_ext = os.path.splitext(input_path)
            output_path = f"{file_name}_blurred{file_ext}"
            logger.info(f"Output path not provided, generated: {output_path}")

        # Read the image using OpenCV
        logger.info(f"Reading image: {input_path}")
        img = cv2.imread(input_path)
        if img is None:
            logger.error(f"Failed to read image: {input_path}")
            raise ValueError(f"Failed to read image: {input_path}")
        logger.info(f"Image read successfully. Shape: {img.shape}")

        # Create a mask for the areas to be blurred (or not blurred if invert_areas is True)
        mask = np.zeros(img.shape[:2], dtype=np.uint8)

        # Populate the mask based on areas
        for area in areas:
            if "polygon" in area:
                polygon_points = np.array(area["polygon"], dtype=np.int32)
                cv2.fillPoly(mask, [polygon_points], 255)
            elif "x1" in area and "y1" in area and "x2" in area and "y2" in area:
                x1, y1, x2, y2 = area["x1"], area["y1"], area["x2"], area["y2"]
                cv2.rectangle(mask, (x1, y1), (x2, y2), 255, -1)
            else:
                logger.warning("Skipping area due to missing 'polygon' or 'x1,y1,x2,y2' keys.")
                continue

        # If invert_areas is True, invert the mask
        if invert_areas:
            mask = cv2.bitwise_not(mask)
            logger.info("Inverting blur areas: blurring everything EXCEPT the specified regions.")
        else:
            logger.info("Applying blur to specified areas.")

        # Apply blur to the entire image (this will be used for the masked regions)
        # Use the blur_strength from the first area, or config default
        config = get_config()
        global_blur_strength = areas[0].get("blur_strength", config.blur.strength) if areas else config.blur.strength
        if global_blur_strength % 2 == 0:
            global_blur_strength += 1
            logger.warning(f"Adjusted global blur_strength to odd number: {global_blur_strength}")
        
        full_blurred_img = cv2.GaussianBlur(img, (global_blur_strength, global_blur_strength), 0)

        # Combine the original image and the fully blurred image using the mask
        # Where mask is 255 (white), use the blurred image. Where mask is 0 (black), use the original image.
        result_img = np.where(mask[:, :, None] == 255, full_blurred_img, img)

        # Create directory for output if it doesn't exist
        output_dir = os.path.dirname(output_path)
        if output_dir and not os.path.exists(output_dir):
            logger.info(f"Output directory does not exist, creating: {output_dir}")
            os.makedirs(output_dir)
            logger.info(f"Output directory created: {output_dir}")

        # Save the image with blurred areas
        logger.info(f"Saving blurred image to: {output_path}")
        cv2.imwrite(output_path, result_img)
        logger.info(f"Blurred image saved successfully to: {output_path}")

        return output_path
```

**`change_color`** — [src/imagesorcery_mcp/tools/change_color.py:14-82](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/tools/change_color.py#L14-L82) — used by: `change_color`

```python
    @mcp.tool()
    def change_color(
        input_path: Annotated[str, Field(description="Full path to the input image (must be a full path)")],
        palette: Annotated[
            Literal["grayscale", "sepia"],
            Field(description="The color palette to apply. Currently supports 'grayscale' and 'sepia'."),
        ],
        output_path: Annotated[
            Optional[str],
            Field(
                description=(
                    "Full path to save the output image (must be a full path). "
                    "If not provided, will use input filename "
                    "with a suffix based on the palette (e.g., '_grayscale')."
                )
            ),
        ] = None,
    ) -> str:
        """
        Change the color palette of an image.
        
        This tool applies a predefined color transformation to an image.
        Currently supported palettes are 'grayscale' and 'sepia'.
        
        Returns:
            Path to the image with the new color palette.
        """
        logger.info(f"Change color tool requested for image: {input_path} with palette: {palette}")

        # Check if input file exists
        if not os.path.exists(input_path):
            logger.error(f"Input file not found: {input_path}")
            raise FileNotFoundError(f"Input file not found: {input_path}. Please provide a full path to the file.")

        # Generate output path if not provided
        if not output_path:
            file_name, file_ext = os.path.splitext(input_path)
            output_path = f"{file_name}_{palette}{file_ext}"
            logger.info(f"Output path not provided, generated: {output_path}")

        # Read the image using OpenCV
        img = cv2.imread(input_path)
        if img is None:
            logger.error(f"Failed to read image: {input_path}")
            raise ValueError(f"Failed to read image: {input_path}")

        # Apply the selected color palette
        if palette == "grayscale":
            logger.info("Applying grayscale palette")
            output_img = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
        elif palette == "sepia":
            logger.info("Applying sepia palette")
            # Sepia transformation matrix
            sepia_kernel = np.array([[0.272, 0.534, 0.131], [0.349, 0.686, 0.168], [0.393, 0.769, 0.189]])
            # Apply the transformation
            sepia_img = cv2.transform(img, sepia_kernel)
            # Clip values to be in the 0-255 range
            output_img = np.clip(sepia_img, 0, 255).astype(np.uint8)

        # Create directory for output if it doesn't exist
        output_dir = os.path.dirname(output_path)
        if output_dir and not os.path.exists(output_dir):
            os.makedirs(output_dir)

        # Save the image
        cv2.imwrite(output_path, output_img)
        logger.info(f"Transformed image saved successfully to: {output_path}")

        return output_path
```

**`crop`** — [src/imagesorcery_mcp/tools/crop.py:13-88](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/tools/crop.py#L13-L88) — used by: `crop`

```python
    @mcp.tool()
    def crop(
        input_path: Annotated[str, Field(description="Full path to the input image (must be a full path)")],
        x1: Annotated[
            int,
            Field(description="X-coordinate of the top-left corner"),
        ],
        y1: Annotated[
            int,
            Field(description="Y-coordinate of the top-left corner"),
        ],
        x2: Annotated[
            int,
            Field(description="X-coordinate of the bottom-right corner"),
        ],
        y2: Annotated[
            int,
            Field(description="Y-coordinate of the bottom-right corner"),
        ],
        output_path: Annotated[
            str,
            Field(
                description=(
                    "Full path to save the output image (must be a full path). "
                    "If not provided, will use input filename "
                    "with '_cropped' suffix."
                )
            ),
        ] = None,
    ) -> str:
        """
        Crop an image using OpenCV's NumPy slicing approach
        with OpenMCP's bounding box annotations.

        Returns:
            Path to the cropped image
        """
        logger.info(f"Crop tool requested for image: {input_path} with region [{x1}, {y1}, {x2}, {y2}]")

        # Check if input file exists
        if not os.path.exists(input_path):
            logger.error(f"Input file not found: {input_path}")
            raise FileNotFoundError(f"Input file not found: {input_path}. Please provide a full path to the file.")

        # Generate output path if not provided
        if not output_path:
            file_name, file_ext = os.path.splitext(input_path)
            output_path = f"{file_name}_cropped{file_ext}"
            logger.info(f"Output path not provided, generated: {output_path}")

        # Read the image using OpenCV
        logger.info(f"Reading image: {input_path}")
        img = cv2.imread(input_path)
        if img is None:
            logger.error(f"Failed to read image: {input_path}")
            raise ValueError(f"Failed to read image: {input_path}")
        logger.info(f"Image read successfully. Shape: {img.shape}")

        # Crop the image using NumPy slicing
        logger.info(f"Cropping image with region [{x1}, {y1}, {x2}, {y2}]")
        cropped_img = img[y1:y2, x1:x2]
        logger.info(f"Image cropped successfully. New shape: {cropped_img.shape}")

        # Create directory for output if it doesn't exist
        output_dir = os.path.dirname(output_path)
        if output_dir and not os.path.exists(output_dir):
            logger.info(f"Output directory does not exist, creating: {output_dir}")
            os.makedirs(output_dir)
            logger.info(f"Output directory created: {output_dir}")

        # Save the cropped image
        logger.info(f"Saving cropped image to: {output_path}")
        cv2.imwrite(output_path, cropped_img)
        logger.info(f"Cropped image saved successfully to: {output_path}")

        return output_path
```

**`get_model_path`** — [src/imagesorcery_mcp/tools/detect.py:15-23](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/tools/detect.py#L15-L23) — used by: `detect`

```python
def get_model_path(model_name):
    """Get the path to a model in the models directory."""
    logger.info(f"Attempting to get path for model: {model_name}")
    model_path = Path("models") / model_name
    if model_path.exists():
        logger.info(f"Model found at: {model_path}")
        return str(model_path)
    logger.warning(f"Model not found in models directory: {model_name}")
    return None
```

**`detect`** — [src/imagesorcery_mcp/tools/detect.py:27-219](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/tools/detect.py#L27-L219) — used by: `detect`

```python
    @mcp.tool()
    def detect(
        input_path: Annotated[str, Field(description="Full path to the input image (must be a full path)")],
        confidence: Annotated[
            Optional[float],
            Field(
                description="Confidence threshold for detection (0.0 to 1.0). If not provided, uses config default.",
                ge=0.0,
                le=1.0,
            ),
        ] = None,
        model_name: Annotated[
            Optional[str],
            Field(
                description="Model name to use for detection (e.g., 'yoloe-11l-seg-pf.pt', 'yolov8m.pt'). If not provided, uses config default.",
            ),
        ] = None,
        return_geometry: Annotated[
            bool, Field(description="If True, returns segmentation masks or polygons for detected objects.")
        ] = False,
        geometry_format: Annotated[
            Literal["mask", "polygon"], Field(description="Format for returned geometry: 'mask' or 'polygon'.")
        ] = "mask",
    ) -> Dict[str, Union[str, List[Dict[str, Any]]]]:
        """
        Detect objects in an image using models from Ultralytics.

        This tool requires pre-downloaded models. Use the download-yolo-models
        command to download models before using this tool.

        If objects aren't common, consider using a specialized model.

        This tool can optionally return segmentation masks or polygons if a segmentation
        model (e.g., one ending in '-seg.pt') is used.

        When 'mask' is chosen for geometry_format, a PNG file is created for each
        detected object's mask. The file path is returned in the 'mask_path' field.

        Returns:
            Dictionary containing the input image path and a list of detected objects.
            Each object includes its class name, confidence score, and bounding box.
            If return_geometry is True, it also includes a 'mask_path' (path to a PNG file) or
            'polygon' (list of points).
        """
        # Get configuration defaults
        config = get_config()

        # Use config defaults if parameters not provided
        if confidence is None:
            confidence = config.detection.confidence_threshold
            logger.info(f"Using config default confidence: {confidence}")

        if model_name is None:
            model_name = config.detection.default_model
            logger.info(f"Using config default model: {model_name}")

        logger.info(
            f"Detect tool requested for image: {input_path} with model: {model_name} and confidence: {confidence}")

        # Check if input file exists
        if not os.path.exists(input_path):
            logger.error(f"Input file not found: {input_path}")
            raise FileNotFoundError(f"Input file not found: {input_path}. Please provide a full path to the file.")

        # Add .pt extension if it doesn't exist
        if not model_name.endswith(".pt"):
            original_model_name = model_name
            model_name = f"{model_name}.pt"
            logger.info(f"Added .pt extension to model name: {original_model_name} -> {model_name}")

        # Try to find the model
        model_path = get_model_path(model_name)

        # If model not found, raise an error with helpful message
        if not model_path:
            logger.error(f"Model {model_name} not found.")
            # List available models
            available_models = []
            models_dir = Path("models")
            
            # Find all .pt files in the models directory and its subdirectories
            if models_dir.exists():
                for file in models_dir.glob("**/*.pt"):
                    available_models.append(str(file.relative_to(models_dir)))

            error_msg = (
                f"Model {model_name} not found. "
                f"Available local models: "
                f"{', '.join(available_models) if available_models else 'None'}\n"
                "To use this tool, you need to download the model first using:\n"
                "download-yolo-models --ultralytics MODEL_NAME\n"
                "or\n"
                "download-yolo-models --huggingface REPO_ID[:FILENAME]\n"
                "Models will be downloaded to the 'models' directory "
                "in the project root."
            )
            raise RuntimeError(error_msg)

        try:
            # Set environment variable to use the models directory
            os.environ["YOLO_CONFIG_DIR"] = str(Path("models").absolute())
            logger.info(f"Set YOLO_CONFIG_DIR environment variable to: {os.environ['YOLO_CONFIG_DIR']}")

            # Import here to avoid loading ultralytics if not needed
            logger.info("Importing Ultralytics")
            from ultralytics import YOLO
            logger.info("Ultralytics imported successfully")

            # Load the model from the found path
            logger.info(f"Loading model from: {model_path}")
            model = YOLO(model_path)
            logger.info("Model loaded successfully")

            # Run inference on the image
            logger.info(f"Running inference on {input_path} with confidence {confidence}")
            results = model(input_path, conf=confidence)[0]
            logger.info(f"Inference completed. Found {len(results.boxes)} detections.")

            if return_geometry and results.masks is None:
                raise ValueError(
```
*… cut: 73 more lines (see link)*

**`draw_arrows`** — [src/imagesorcery_mcp/tools/draw_arrows.py:13-96](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/tools/draw_arrows.py#L13-L96) — used by: `draw_arrows`

```python
    @mcp.tool()
    def draw_arrows(
        input_path: Annotated[str, Field(description="Full path to the input image (must be a full path)")],
        arrows: Annotated[
            List[Dict[str, Any]],
            Field(
                description=(
                    "List of arrow items to draw. Each item should have: "
                    "'x1' (int), 'y1' (int) - start point, "
                    "'x2' (int), 'y2' (int) - end point, and optionally "
                    "'color' (list of 3 ints [B,G,R]), "
                    "'thickness' (int), 'tip_length' (float, relative to arrow length)"
                )
            ),
        ],
        output_path: Annotated[
            Optional[str],
            Field(
                description=(
                    "Full path to save the output image (must be a full path). "
                    "If not provided, will use input filename "
                    "with '_with_arrows' suffix."
                )
            ),
        ] = None,
    ) -> str:
        """
        Draw arrows on an image using OpenCV.
        
        This tool allows adding multiple arrows to an image with customizable
        start and end points, color, thickness, and tip length.
        
        Each arrow is defined by its start point (x1, y1) and end point (x2, y2).
        The 'tip_length' is relative to the arrow's length (e.g., 0.1 means 10%).
        
        Returns:
            Path to the image with drawn arrows
        """
        logger.info(f"Draw arrows tool requested for image: {input_path} with {len(arrows)} arrows")

        # Check if input file exists
        if not os.path.exists(input_path):
            logger.error(f"Input file not found: {input_path}")
            raise FileNotFoundError(f"Input file not found: {input_path}. Please provide a full path to the file.")

        # Generate output path if not provided
        if not output_path:
            file_name, file_ext = os.path.splitext(input_path)
            output_path = f"{file_name}_with_arrows{file_ext}"
            logger.info(f"Output path not provided, generated: {output_path}")

        # Read the image using OpenCV
        logger.info(f"Reading image: {input_path}")
        img = cv2.imread(input_path)
        if img is None:
            logger.error(f"Failed to read image: {input_path}")
            raise ValueError(f"Failed to read image: {input_path}")
        logger.info(f"Image read successfully. Shape: {img.shape}")

        # Draw each arrow on the image
        for i, arrow_item in enumerate(arrows):
            x1, y1 = arrow_item["x1"], arrow_item["y1"]
            x2, y2 = arrow_item["x2"], arrow_item["y2"]
            
            color = arrow_item.get("color", [0, 0, 0])  # Default: black
            thickness = arrow_item.get("thickness", 1)
            tip_length = arrow_item.get("tip_length", 0.1)
            
            logger.debug(f"Drawing arrow {i+1}: from ({x1},{y1}) to ({x2},{y2}), color={color}, thickness={thickness}, tip_length={tip_length}")

            cv2.arrowedLine(img, (x1, y1), (x2, y2), color, thickness, tipLength=tip_length)
            logger.debug(f"Arrow {i+1} drawn")

        # Create directory for output if it doesn't exist
        output_dir = os.path.dirname(output_path)
        if output_dir and not os.path.exists(output_dir):
            logger.info(f"Output directory does not exist, creating: {output_dir}")
            os.makedirs(output_dir)
            logger.info(f"Output directory created: {output_dir}")

        cv2.imwrite(output_path, img)
        logger.info(f"Image with arrows saved successfully to: {output_path}")

        return output_path
```

**`draw_circles`** — [src/imagesorcery_mcp/tools/draw_circle.py:23-105](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/tools/draw_circle.py#L23-L105) — used by: `draw_circles`

```python
    @mcp.tool()
    def draw_circles(
        input_path: Annotated[str, Field(description="Full path to the input image (must be a full path)")],
        circles: Annotated[
            List[CircleItem],
            Field(
                description=(
                    "List of circle items to draw. Each item should have: "
                    "'center_x' (int), 'center_y' (int), 'radius' (int), and optionally "
                    "'color' (list of 3 ints [B,G,R]), "
                    "'thickness' (int), 'filled' (bool)"
                )
            ),
        ],
        output_path: Annotated[
            Optional[str],
            Field(
                description=(
                    "Full path to save the output image (must be a full path). "
                    "If not provided, will use input filename "
                    "with '_with_circles' suffix."
                )
            ),
        ] = None,
    ) -> str:
        """
        Draw circles on an image using OpenCV.
        
        This tool allows adding multiple circles to an image with customizable
        center, radius, color, thickness, and fill option.
        
        Each circle is defined by its center coordinates (center_x, center_y) and radius.
        
        Returns:
            Path to the image with drawn circles
        """
        logger.info(f"Draw circles tool requested for image: {input_path} with {len(circles)} circles")

        # Check if input file exists
        if not os.path.exists(input_path):
            logger.error(f"Input file not found: {input_path}")
            raise FileNotFoundError(f"Input file not found: {input_path}. Please provide a full path to the file.")

        # Generate output path if not provided
        if not output_path:
            file_name, file_ext = os.path.splitext(input_path)
            output_path = f"{file_name}_with_circles{file_ext}"
            logger.info(f"Output path not provided, generated: {output_path}")

        # Read the image using OpenCV
        logger.info(f"Reading image: {input_path}")
        img = cv2.imread(input_path)
        if img is None:
            logger.error(f"Failed to read image: {input_path}")
            raise ValueError(f"Failed to read image: {input_path}")
        logger.info(f"Image read successfully. Shape: {img.shape}")

        # Draw each circle on the image
        for i, circle_item in enumerate(circles):
            center_x = circle_item.center_x
            center_y = circle_item.center_y
            radius = circle_item.radius
            color = circle_item.color
            thickness = circle_item.thickness
            filled = circle_item.filled
            
            logger.debug(f"Drawing circle {i+1}: center=({center_x}, {center_y}), radius={radius}, color={color}, thickness={thickness}, filled={filled}")

            if filled:
                thickness = -1
            
            cv2.circle(img, (center_x, center_y), radius, color, thickness)
            logger.debug(f"Circle {i+1} drawn")

        output_dir = os.path.dirname(output_path)
        if output_dir and not os.path.exists(output_dir):
            os.makedirs(output_dir)
            logger.info(f"Output directory created: {output_dir}")

        cv2.imwrite(output_path, img)
        logger.info(f"Image with circles saved successfully to: {output_path}")

        return output_path
```

**`draw_lines`** — [src/imagesorcery_mcp/tools/draw_lines.py:13-94](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/tools/draw_lines.py#L13-L94) — used by: `draw_lines`

```python
    @mcp.tool()
    def draw_lines(
        input_path: Annotated[str, Field(description="Full path to the input image (must be a full path)")],
        lines: Annotated[
            List[Dict[str, Any]],
            Field(
                description=(
                    "List of line items to draw. Each item should have: "
                    "'x1' (int), 'y1' (int) - start point, "
                    "'x2' (int), 'y2' (int) - end point, and optionally "
                    "'color' (list of 3 ints [B,G,R]), "
                    "'thickness' (int)"
                )
            ),
        ],
        output_path: Annotated[
            Optional[str],
            Field(
                description=(
                    "Full path to save the output image (must be a full path). "
                    "If not provided, will use input filename "
                    "with '_with_lines' suffix."
                )
            ),
        ] = None,
    ) -> str:
        """
        Draw lines on an image using OpenCV.
        
        This tool allows adding multiple lines to an image with customizable
        start and end points, color, and thickness.
        
        Each line is defined by its start point (x1, y1) and end point (x2, y2).
        
        Returns:
            Path to the image with drawn lines
        """
        logger.info(f"Draw lines tool requested for image: {input_path} with {len(lines)} lines")

        # Check if input file exists
        if not os.path.exists(input_path):
            logger.error(f"Input file not found: {input_path}")
            raise FileNotFoundError(f"Input file not found: {input_path}. Please provide a full path to the file.")

        # Generate output path if not provided
        if not output_path:
            file_name, file_ext = os.path.splitext(input_path)
            output_path = f"{file_name}_with_lines{file_ext}"
            logger.info(f"Output path not provided, generated: {output_path}")

        # Read the image using OpenCV
        logger.info(f"Reading image: {input_path}")
        img = cv2.imread(input_path)
        if img is None:
            logger.error(f"Failed to read image: {input_path}")
            raise ValueError(f"Failed to read image: {input_path}")
        logger.info(f"Image read successfully. Shape: {img.shape}")

        # Draw each line on the image
        for i, line_item in enumerate(lines):
            x1, y1 = line_item["x1"], line_item["y1"]
            x2, y2 = line_item["x2"], line_item["y2"]
            
            color = line_item.get("color", [0, 0, 0])  # Default: black
            thickness = line_item.get("thickness", 1)
            
            logger.debug(f"Drawing line {i+1}: from ({x1},{y1}) to ({x2},{y2}), color={color}, thickness={thickness}")

            cv2.line(img, (x1, y1), (x2, y2), color, thickness)
            logger.debug(f"Line {i+1} drawn")

        # Create directory for output if it doesn't exist
        output_dir = os.path.dirname(output_path)
        if output_dir and not os.path.exists(output_dir):
            logger.info(f"Output directory does not exist, creating: {output_dir}")
            os.makedirs(output_dir)
            logger.info(f"Output directory created: {output_dir}")

        cv2.imwrite(output_path, img)
        logger.info(f"Image with lines saved successfully to: {output_path}")

        return output_path
```

**`draw_rectangles`** — [src/imagesorcery_mcp/tools/draw_rectangle.py:13-112](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/tools/draw_rectangle.py#L13-L112) — used by: `draw_rectangles`

```python
    @mcp.tool()
    def draw_rectangles(
        input_path: Annotated[str, Field(description="Full path to the input image (must be a full path)")],
        rectangles: Annotated[
            List[Dict[str, Any]],
            Field(
                description=(
                    "List of rectangle items to draw. Each item should have: "
                    "'x1' (int), 'y1' (int), 'x2' (int), 'y2' (int), and optionally "
                    "'color' (list of 3 ints [B,G,R]), "
                    "'thickness' (int), 'filled' (bool)"
                )
            ),
        ],
        output_path: Annotated[
            Optional[str],
            Field(
                description=(
                    "Full path to save the output image (must be a full path). "
                    "If not provided, will use input filename "
                    "with '_with_rectangles' suffix."
                )
            ),
        ] = None,
    ) -> str:
        """
        Draw rectangles on an image using OpenCV.
        
        This tool allows adding multiple rectangles to an image with customizable
        position, color, thickness, and fill option.
        
        Each rectangle is defined by two points: (x1, y1) for the top-left corner
        and (x2, y2) for the bottom-right corner.
        
        Returns:
            Path to the image with drawn rectangles
        """
        logger.info(f"Draw rectangles tool requested for image: {input_path} with {len(rectangles)} rectangles")

        # Check if input file exists
        if not os.path.exists(input_path):
            logger.error(f"Input file not found: {input_path}")
            raise FileNotFoundError(f"Input file not found: {input_path}. Please provide a full path to the file.")

        # Generate output path if not provided
        if not output_path:
            file_name, file_ext = os.path.splitext(input_path)
            output_path = f"{file_name}_with_rectangles{file_ext}"
            logger.info(f"Output path not provided, generated: {output_path}")

        # Read the image using OpenCV
        logger.info(f"Reading image: {input_path}")
        img = cv2.imread(input_path)
        if img is None:
            logger.error(f"Failed to read image: {input_path}")
            raise ValueError(f"Failed to read image: {input_path}")
        logger.info(f"Image read successfully. Shape: {img.shape}")

        # Draw each rectangle on the image
        for i, rect_item in enumerate(rectangles):
            # Extract rectangle coordinates (required)
            x1 = rect_item["x1"]
            y1 = rect_item["y1"]
            x2 = rect_item["x2"]
            y2 = rect_item["y2"]
            
            # Extract optional parameters with defaults
            color = rect_item.get("color", [0, 0, 0])  # Default: black
            thickness = rect_item.get("thickness", 1)
            filled = rect_item.get("filled", False)
            
            logger.debug(f"Drawing rectangle {i+1}: x1={x1}, y1={y1}, x2={x2}, y2={y2}, color={color}, thickness={thickness}, filled={filled}")

            # If filled is True, set thickness to -1 (OpenCV's way of filling shapes)
            if filled:
                thickness = -1
            
            # Draw the rectangle on the image
            cv2.rectangle(
                img, 
                (x1, y1), 
                (x2, y2), 
                color, 
                thickness
            )
            logger.debug(f"Rectangle {i+1} drawn")

        # Create directory for output if it doesn't exist
        output_dir = os.path.dirname(output_path)
        if output_dir and not os.path.exists(output_dir):
            logger.info(f"Output directory does not exist, creating: {output_dir}")
            os.makedirs(output_dir)
            logger.info(f"Output directory created: {output_dir}")

        # Save the image with rectangles
        logger.info(f"Saving image with rectangles to: {output_path}")
        cv2.imwrite(output_path, img)
        logger.info(f"Image with rectangles saved successfully to: {output_path}")

        return output_path
```

**`draw_texts`** — [src/imagesorcery_mcp/tools/draw_text.py:14-137](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/tools/draw_text.py#L14-L137) — used by: `draw_texts`

```python
    @mcp.tool()
    def draw_texts(
        input_path: Annotated[str, Field(description="Full path to the input image (must be a full path)")],
        texts: Annotated[
            List[Dict[str, Any]],
            Field(
                description=(
                    "List of text items to draw. Each item should have: "
                    "'text' (string), 'x' (int), 'y' (int), and optionally "
                    "'font_scale' (float), 'color' (list of 3 ints [B,G,R]), "
                    "'thickness' (int), 'font_face' (string)"
                )
            ),
        ],
        output_path: Annotated[
            Optional[str],
            Field(
                description=(
                    "Full path to save the output image (must be a full path). "
                    "If not provided, will use input filename "
                    "with '_with_text' suffix."
                )
            ),
        ] = None,
    ) -> str:
        """
        Draw text on an image using OpenCV.
        
        This tool allows adding multiple text elements to an image with customizable
        position, font, size, color, and thickness.
        
        Available font_face options:
        - 'FONT_HERSHEY_SIMPLEX' (default)
        - 'FONT_HERSHEY_PLAIN'
        - 'FONT_HERSHEY_DUPLEX'
        - 'FONT_HERSHEY_COMPLEX'
        - 'FONT_HERSHEY_TRIPLEX'
        - 'FONT_HERSHEY_COMPLEX_SMALL'
        - 'FONT_HERSHEY_SCRIPT_SIMPLEX'
        - 'FONT_HERSHEY_SCRIPT_COMPLEX'
        
        Returns:
            Path to the image with drawn text
        """
        logger.info(f"Draw texts tool requested for image: {input_path} with {len(texts)} text items")

        # Check if input file exists
        if not os.path.exists(input_path):
            logger.error(f"Input file not found: {input_path}")
            raise FileNotFoundError(f"Input file not found: {input_path}. Please provide a full path to the file.")

        # Generate output path if not provided
        if not output_path:
            file_name, file_ext = os.path.splitext(input_path)
            output_path = f"{file_name}_with_text{file_ext}"
            logger.info(f"Output path not provided, generated: {output_path}")

        # Read the image using OpenCV
        logger.info(f"Reading image: {input_path}")
        img = cv2.imread(input_path)
        if img is None:
            logger.error(f"Failed to read image: {input_path}")
            raise ValueError(f"Failed to read image: {input_path}")
        logger.info(f"Image read successfully. Shape: {img.shape}")

        # Font face mapping
        font_faces = {
            "FONT_HERSHEY_SIMPLEX": cv2.FONT_HERSHEY_SIMPLEX,
            "FONT_HERSHEY_PLAIN": cv2.FONT_HERSHEY_PLAIN,
            "FONT_HERSHEY_DUPLEX": cv2.FONT_HERSHEY_DUPLEX,
            "FONT_HERSHEY_COMPLEX": cv2.FONT_HERSHEY_COMPLEX,
            "FONT_HERSHEY_TRIPLEX": cv2.FONT_HERSHEY_TRIPLEX,
            "FONT_HERSHEY_COMPLEX_SMALL": cv2.FONT_HERSHEY_COMPLEX_SMALL,
            "FONT_HERSHEY_SCRIPT_SIMPLEX": cv2.FONT_HERSHEY_SCRIPT_SIMPLEX,
            "FONT_HERSHEY_SCRIPT_COMPLEX": cv2.FONT_HERSHEY_SCRIPT_COMPLEX,
        }
        logger.debug("OpenCV font face mapping created")

        # Get configuration defaults
        config = get_config()

        # Draw each text item on the image
        for i, text_item in enumerate(texts):
            # Extract text and position (required)
            text = text_item["text"]
            x = text_item["x"]
            y = text_item["y"]

            # Extract optional parameters with config defaults
            font_scale = text_item.get("font_scale", config.text.font_scale)
            color = text_item.get("color", config.drawing.color)
            thickness = text_item.get("thickness", config.drawing.thickness)
            
            # Get font face (default to SIMPLEX if not specified or invalid)
            font_face_name = text_item.get("font_face", "FONT_HERSHEY_SIMPLEX")
            font_face = font_faces.get(font_face_name, cv2.FONT_HERSHEY_SIMPLEX)
            
            logger.debug(f"Drawing text {i+1}: '{text}' at ({x}, {y}) with font_scale={font_scale}, color={color}, thickness={thickness}, font_face={font_face_name}")

            # Draw the text on the image
            cv2.putText(
                img, 
                text, 
                (x, y), 
                font_face, 
                font_scale, 
                color, 
                thickness
            )
            logger.debug(f"Text {i+1} drawn")

        # Create directory for output if it doesn't exist
        output_dir = os.path.dirname(output_path)
        if output_dir and not os.path.exists(output_dir):
            logger.info(f"Output directory does not exist, creating: {output_dir}")
            os.makedirs(output_dir)
            logger.info(f"Output directory created: {output_dir}")

        # Save the image with text
        logger.info(f"Saving image with text to: {output_path}")
```
*… cut: 4 more lines (see link)*

**`fill`** — [src/imagesorcery_mcp/tools/fill.py:14-250](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/tools/fill.py#L14-L250) — used by: `fill`

```python
    @mcp.tool()
    def fill(
        input_path: Annotated[str, Field(description="Full path to the input image (must be a full path)")],
        areas: Annotated[
            List[Dict[str, Any]],
            Field(
                description=(
                    "List of areas to fill. Each area can be a rectangle ({'x1', 'y1', 'x2', 'y2'}), "
                    "a polygon ({'polygon': [[x,y],...]}), or a mask from a file ({'mask_path': 'path/to/mask.png'}). "
                    "Optionally, include 'color' (list of 3 ints [B,G,R] or None, default black) and "
                    "'opacity' (float 0.0-1.0, default 0.5) INSIDE each area object. "
                    "Example: [{'polygon': [[0,0], [100,0], [100,100]], 'color': [255,0,0], 'opacity': 0.5}]"
                )
            ),
        ],
        invert_areas: Annotated[
            bool,
            Field(
                description="If True, fills everything EXCEPT the specified areas. Useful for background removal."
            ),
        ] = False,
        output_path: Annotated[
            Optional[str],
            Field(
                description=(
                    "Full path to save the output image (must be a full path). "
                    "If not provided, will use input filename "
                    "with '_filled' suffix."
                )
            ),
        ] = None,
    ) -> str:
        """
        Fill specified areas of an image with a color and opacity.
        
        This tool allows filling multiple areas of an image with a customizable
        color and opacity. Each area can be a rectangle, a polygon, or a mask from a PNG file.

        The 'opacity' parameter controls the transparency of the fill. 1.0 is fully opaque,
        0.0 is fully transparent. Default is 0.5.
        The 'color' is in BGR format, e.g., [255, 0, 0] for blue. Default is black.

        If the `color` is set to `None`, the specified area will be made fully transparent,
        effectively deleting it (similar to ImageMagick). In this case, the `opacity`
        parameter is ignored.
        
        If `invert_areas` is True, the tool will fill everything EXCEPT the specified areas.

        Example usage:
        {
            "input_path": "/path/to/image.jpg",
            "areas": [
                {
                    "polygon": [[0, 0], [100, 0], [100, 100], [0, 100]],
                    "color": null,  // Makes area transparent
                    "opacity": 1.0
                }
            ],
            "invert_areas": true,  // Removes background, keeps only the polygon area
            "output_path": "/path/to/output.png"
        }
        
        Returns:
            Path to the image with filled areas
        """
        logger.info(f"Fill tool requested for image: {input_path} with {len(areas)} areas, invert_areas={invert_areas}")

        # Check if input file exists
        if not os.path.exists(input_path):
            logger.error(f"Input file not found: {input_path}")
            raise FileNotFoundError(f"Input file not found: {input_path}. Please provide a full path to the file.")

        # Generate output path if not provided
        if not output_path:
            file_name, file_ext = os.path.splitext(input_path)
            output_path = f"{file_name}_filled{file_ext}"
            logger.info(f"Output path not provided, generated: {output_path}")

        # Read the image using OpenCV
        logger.info(f"Reading image: {input_path}")
        img = cv2.imread(input_path, cv2.IMREAD_UNCHANGED)
        if img is None:
            logger.error(f"Failed to read image: {input_path}")
            raise ValueError(f"Failed to read image: {input_path}")
        logger.info(f"Image read successfully. Shape: {img.shape}")

        # If any area requests transparency OR invert_areas is used with transparency, ensure we have an alpha channel
        if any(area.get("color") is None for area in areas) or (invert_areas and areas and areas[0].get("color") is None):
            if len(img.shape) < 3 or img.shape[2] == 3:
                logger.info("Converting image to BGRA to support transparency")
                img = cv2.cvtColor(img, cv2.COLOR_BGR2BGRA if len(img.shape) > 2 and img.shape[2] == 3 else cv2.COLOR_GRAY2BGRA)

        # Create mask for invert mode if needed
        if invert_areas:
            # Create a mask where specified areas are 0 (don't fill) and everything else is 255 (fill)
            mask = np.ones(img.shape[:2], dtype=np.uint8) * 255
            
            # Mark each area as 0 (don't fill)
            for area in areas:
                if "mask_path" in area:
                    if not os.path.exists(area["mask_path"]):
                        logger.warning(f"Mask file not found: {area['mask_path']}. Skipping.")
                        continue
                    area_mask = cv2.imread(area["mask_path"], cv2.IMREAD_GRAYSCALE)
                    if area_mask is None:
                        logger.warning(f"Failed to read mask file: {area['mask_path']}. Skipping.")
                        continue
                    # Resize mask to match image dimensions if necessary
                    if area_mask.shape != mask.shape:
                        area_mask = cv2.resize(area_mask, (mask.shape[1], mask.shape[0]), interpolation=cv2.INTER_NEAREST)
                    mask[area_mask > 0] = 0  # Set area to not fill
                elif "polygon" in area:
                    polygon_points = np.array(area["polygon"], dtype=np.int32)
                    cv2.fillPoly(mask, [polygon_points], 0)
                elif "x1" in area and "y1" in area and "x2" in area and "y2" in area:
                    x1, y1, x2, y2 = int(area["x1"]), int(area["y1"]), int(area["x2"]), int(area["y2"])
                    mask[y1:y2, x1:x2] = 0
            
            # Get fill parameters from the first area
            color = areas[0].get("color") if areas else None
```
*… cut: 117 more lines (see link)*

**`get_model_path`** — [src/imagesorcery_mcp/tools/find.py:15-23](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/tools/find.py#L15-L23) — used by: `find`

```python
def get_model_path(model_name):
    """Get the path to a model in the models directory."""
    logger.info(f"Attempting to get path for model: {model_name}")
    model_path = Path("models") / model_name
    if model_path.exists():
        logger.info(f"Model found at: {model_path}")
        return str(model_path)
    logger.warning(f"Model not found in models directory: {model_name}")
    return None
```

**`find`** — [src/imagesorcery_mcp/tools/find.py:47-348](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/tools/find.py#L47-L348) — used by: `find`

```python
    @mcp.tool()
    def find(
        input_path: Annotated[str, Field(description="Full path to the input image (must be a full path)")],
        description: Annotated[
            str, Field(description="Text description of the object to find")
        ],
        confidence: Annotated[
            Optional[float],
            Field(
                description="Confidence threshold for detection (0.0 to 1.0). If not provided, uses config default.",
                ge=0.0,
                le=1.0,
            ),
        ] = None,
        model_name: Annotated[
            Optional[str],
            Field(
                description="Model name to use for finding objects (must support text prompts). If not provided, uses config default.",
            ),
        ] = None,
        return_all_matches: Annotated[
            bool, Field(description="If True, returns all matching objects; if False, returns only the best match")
        ] = False,
        return_geometry: Annotated[
            bool, Field(description="If True, returns segmentation masks or polygons for found objects.")
        ] = False,
        geometry_format: Annotated[
            Literal["mask", "polygon"], Field(description="Format for returned geometry: 'mask' or 'polygon'.")
        ] = "mask",
    ) -> Dict[str, Union[str, List[Dict[str, Any]], bool]]:
        """
        Find objects in an image based on a text description.
        
        This tool uses open-vocabulary detection models to find objects matching a text description.
        It requires pre-downloaded YOLOE models that support text prompts (e.g. yoloe-11l-seg.pt).

        This tool can optionally return segmentation masks or polygons.

        When 'mask' is chosen for geometry_format, a PNG file is created for each
        found object's mask. The file path is returned in the 'mask_path' field.

        Returns:
            Dictionary containing the input image path and a list of found objects.
            Each object includes its confidence score and bounding box. If return_geometry
            is True, it also includes a 'mask_path' (path to a PNG file) or
            'polygon' (list of points).
        """
        # Get configuration defaults
        config = get_config()

        # Use config defaults if parameters not provided
        if confidence is None:
            confidence = config.find.confidence_threshold
            logger.info(f"Using config default confidence: {confidence}")

        if model_name is None:
            model_name = config.find.default_model
            logger.info(f"Using config default model: {model_name}")

        logger.info(
            f"Find tool requested for image: {input_path}, description: '{description}', model: {model_name}, "
            f"confidence: {confidence}, return_all_matches: {return_all_matches}, "
            f"return_geometry: {return_geometry}, geometry_format: {geometry_format}"
        )

        # Check if input file exists
        if not os.path.exists(input_path):
            logger.error(f"Input file not found: {input_path}")
            raise FileNotFoundError(f"Input file not found: {input_path}. Please provide a full path to the file.")

        # Add .pt extension if it doesn't exist
        if not model_name.endswith(".pt"):
            original_model_name = model_name
            model_name = f"{model_name}.pt"
            logger.info(f"Added .pt extension to model name: {original_model_name} -> {model_name}")

        # Try to find the model
        model_path = get_model_path(model_name)
        logger.info(f"Resolved model path: {model_path}")

        # If model not found, raise an error with helpful message
        if not model_path:
            logger.error(f"Model {model_name} not found.")
            # List available models
            available_models = []
            models_dir = Path("models")
            
            # Find all .pt files in the models directory and its subdirectories
            if models_dir.exists():
                for file in models_dir.glob("**/*.pt"):
                    available_models.append(str(file.relative_to(models_dir)))

            # Filter for models that support text prompts
            text_prompt_models = [
                model for model in available_models 
                if "yoloe" in model.lower() and not model.lower().endswith("-pf.pt")
            ]

            error_msg = (
                f"Model {model_name} not found. "
                f"Available models supporting text prompts: "
                f"{', '.join(text_prompt_models) if text_prompt_models else 'None'}\n"
                "To use this tool, you need to download a model that supports text prompts first using:\n"
                "download-yolo-models --ultralytics MODEL_NAME\n"
                "Recommended models: yoloe-11l-seg.pt\n"
                "Models will be downloaded to the 'models' directory "
                "in the project root."
            )
            raise RuntimeError(error_msg)

        # Check if the model supports text prompts
        if not ("yoloe" in model_name.lower() and not model_name.lower().endswith("-pf.pt")):
            logger.error(f"Model {model_name} does not support text prompts.")
            raise ValueError(
                f"The model {model_name} does not support text prompts. "
                f"Please use a model that supports text prompts, such as "
                f"yoloe-11l-seg.pt"
            )
            
        # Check if CLIP is installed and the model is available
```
*… cut: 182 more lines (see link)*

**`ocr`** — [src/imagesorcery_mcp/tools/ocr.py:13-155](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/tools/ocr.py#L13-L155) — used by: `ocr`

```python
    @mcp.tool()
    def ocr(
        input_path: Annotated[str, Field(description="Full path to the input image (must be a full path)")],
        language: Annotated[
            Optional[str],
            Field(
                description="Language code for OCR (e.g., 'en', 'ru', 'fr', etc.). If not provided, uses config default.",
            ),
        ] = None,
    ) -> Dict[str, Union[str, List[Dict[str, Union[str, float, List[float]]]]]]:
        """
        Performs Optical Character Recognition (OCR) on an image using EasyOCR.

        This tool extracts text from images in various languages. The default language is English,
        but you can specify other languages using their language codes (e.g., 'en', 'ru', 'fr', etc.).

        Returns:
            Dictionary containing the input image path and a list of detected text segments
            with their text content, confidence scores, and bounding box coordinates.
        """
        # Get configuration defaults
        config = get_config()

        # Use config default if language not provided
        if language is None:
            language = config.ocr.language
            logger.info(f"Using config default language: {language}")

        logger.info(f"OCR requested for image: {input_path} with language: {language}")

        # Check if input file exists
        if not os.path.exists(input_path):
            logger.error(f"Input file not found: {input_path}")
            raise FileNotFoundError(f"Input file not found: {input_path}. Please provide a full path to the file.")

        try:
            # Import here to avoid loading dependencies if not needed
            import cv2
            import easyocr
            
            logger.info("EasyOCR imported successfully")

            # Read the image
            logger.info(f"Reading image from: {input_path}")
            img = cv2.imread(input_path)
            if img is None:
                logger.error(f"Failed to read image: {input_path}")
                raise ValueError(f"Failed to read image: {input_path}. The file may be corrupted or not an image.")
            
            # Check image dimensions and convert to grayscale
            logger.info(f"Image shape: {img.shape}")
            if len(img.shape) == 3:
                img_gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
                logger.info(f"Converted image to grayscale: {img_gray.shape}")
            else:
                img_gray = img
                logger.info("Image is already grayscale")

            # Create reader with specified language
            logger.info(f"Creating EasyOCR reader for language: {language}")
            reader = easyocr.Reader([language])
            logger.info("EasyOCR reader created successfully")

            # Perform OCR directly on the numpy array
            logger.info("Starting OCR processing on image array")
            results = reader.readtext(img_gray)  # Pass the numpy array directly
            logger.info(f"OCR processing completed with {len(results)} text segments found")

            # Process results
            text_segments = []
            for i, result in enumerate(results):
                # EasyOCR can return results in different formats depending on the version
                # Handle both possible formats
                if len(result) == 3:
                    # Format: (bbox, text, confidence)
                    bbox, text, confidence = result
                elif len(result) == 4:
                    # Format: (bbox, text, confidence, _)
                    bbox, text, confidence, _ = result
                else:
                    # Unknown format, try to extract what we can
                    logger.warning(f"Unexpected result format for segment {i}: {result}")
                    bbox = result[0] if len(result) > 0 else [[0, 0], [0, 0], [0, 0], [0, 0]]
                    text = result[1] if len(result) > 1 else ""
                    confidence = result[2] if len(result) > 2 else 0.0

                # EasyOCR returns bounding box as 4 points (top-left, top-right, bottom-right, bottom-left)
                # Convert to [x1, y1, x2, y2] format (top-left and bottom-right corners)
                x_coords = [point[0] for point in bbox]
                y_coords = [point[1] for point in bbox]
                x1, y1 = min(x_coords), min(y_coords)
                x2, y2 = max(x_coords), max(y_coords)

                text_segments.append(
                    {
                        "text": text,
                        "confidence": float(confidence),
                        "bbox": [float(x1), float(y1), float(x2), float(y2)]
                    }
                )
                logger.debug(f"Processed segment {i}: text='{text[:30]}...' confidence={confidence:.2f}")

            logger.info(f"OCR completed successfully for {input_path}")
            return {"image_path": input_path, "text_segments": text_segments}

        except ImportError as e:
            if "easyocr" in str(e).lower():
                error_msg = (
                    "EasyOCR is not installed. "
                    "Please install it first using: "
                    "pip install easyocr"
                )
            elif "cv2" in str(e).lower():
                error_msg = (
                    "OpenCV (cv2) is not installed. "
                    "Please install it first using: "
                    "pip install opencv-python"
                )
            else:
                error_msg = f"Required dependency not installed: {str(e)}"
```
*… cut: 23 more lines (see link)*

**`overlay`** — [src/imagesorcery_mcp/tools/overlay.py:14-120](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/tools/overlay.py#L14-L120) — used by: `overlay`

```python
    @mcp.tool()
    def overlay(
        base_image_path: Annotated[str, Field(description="Full path to the base image (must be a full path)")],
        overlay_image_path: Annotated[
            str, Field(description="Full path to the overlay image (must be a full path). This image can have transparency.")
        ],
        x: Annotated[int, Field(description="X-coordinate of the top-left corner of the overlay image on the base image.")],
        y: Annotated[int, Field(description="Y-coordinate of the top-left corner of the overlay image on the base image.")],
        output_path: Annotated[
            Optional[str],
            Field(
                description=(
                    "Full path to save the output image (must be a full path). "
                    "If not provided, will use the base image filename "
                    "with '_overlaid' suffix."
                )
            ),
        ] = None,
    ) -> str:
        """
        Overlays one image on top of another, handling transparency.

        This tool places an overlay image onto a base image at a specified (x, y)
        coordinate. If the overlay image has an alpha channel (e.g., a transparent PNG),
        it will be blended correctly with the base image. If the overlay extends
        beyond the boundaries of the base image, it will be cropped.

        Returns:
            Path to the resulting image.
        """
        logger.info(f"Overlay tool requested for base image: {base_image_path}, overlay image: {overlay_image_path}")

        # Check if input files exist
        if not os.path.exists(base_image_path):
            logger.error(f"Base image not found: {base_image_path}")
            raise FileNotFoundError(f"Base image not found: {base_image_path}. Please provide a full path to the file.")
        if not os.path.exists(overlay_image_path):
            logger.error(f"Overlay image not found: {overlay_image_path}")
            raise FileNotFoundError(f"Overlay image not found: {overlay_image_path}. Please provide a full path to the file.")

        # Generate output path if not provided
        if not output_path:
            file_name, file_ext = os.path.splitext(base_image_path)
            output_path = f"{file_name}_overlaid{file_ext}"
            logger.info(f"Output path not provided, generated: {output_path}")

        # Read images
        base_img = cv2.imread(base_image_path)
        overlay_img = cv2.imread(overlay_image_path, cv2.IMREAD_UNCHANGED)

        if base_img is None:
            logger.error(f"Failed to read base image: {base_image_path}")
            raise ValueError(f"Failed to read base image: {base_image_path}")
        if overlay_img is None:
            logger.error(f"Failed to read overlay image: {overlay_image_path}")
            raise ValueError(f"Failed to read overlay image: {overlay_image_path}")

        # Get dimensions
        base_h, base_w, _ = base_img.shape
        overlay_h, overlay_w, _ = overlay_img.shape

        # Handle coordinates and potential cropping of the overlay
        x_start, y_start = x, y
        x_end, y_end = x + overlay_w, y + overlay_h
        overlay_x_start, overlay_y_start = 0, 0
        overlay_x_end, overlay_y_end = overlay_w, overlay_h

        if x_start < 0:
            overlay_x_start = -x_start
            x_start = 0
        if y_start < 0:
            overlay_y_start = -y_start
            y_start = 0
        if x_end > base_w:
            overlay_x_end -= x_end - base_w
            x_end = base_w
        if y_end > base_h:
            overlay_y_end -= y_end - base_h
            y_end = base_h

        if x_start >= x_end or y_start >= y_end:
            logger.warning("Overlay is completely outside the base image. No changes made.")
            cv2.imwrite(output_path, base_img)
            return output_path

        overlay_img = overlay_img[overlay_y_start:overlay_y_end, overlay_x_start:overlay_x_end]
        roi = base_img[y_start:y_end, x_start:x_end]

        if overlay_img.shape[2] == 4:
            logger.info("Overlay image has alpha channel. Performing alpha blending.")
            alpha = overlay_img[:, :, 3] / 255.0
            overlay_colors = overlay_img[:, :, :3]
            alpha_mask = cv2.merge([alpha, alpha, alpha])
            blended_roi = (alpha_mask * overlay_colors) + ((1 - alpha_mask) * roi)
            base_img[y_start:y_end, x_start:x_end] = blended_roi.astype(np.uint8)
        else:
            logger.info("Overlay image has no alpha channel. Pasting directly.")
            base_img[y_start:y_end, x_start:x_end] = overlay_img

        output_dir = os.path.dirname(output_path)
        if output_dir and not os.path.exists(output_dir):
            os.makedirs(output_dir)

        cv2.imwrite(output_path, base_img)
        logger.info(f"Overlaid image saved successfully to: {output_path}")

        return output_path
```

**`resize`** — [src/imagesorcery_mcp/tools/resize.py:14-175](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/tools/resize.py#L14-L175) — used by: `resize`

```python
    @mcp.tool()
    def resize(
        input_path: Annotated[str, Field(description="Full path to the input image (must be a full path)")],
        width: Annotated[
            Optional[int],
            Field(
                description=(
                    "Target width in pixels. "
                    "If None, will be calculated based on height "
                    "and preserve aspect ratio"
                )
            ),
        ] = None,
        height: Annotated[
            Optional[int],
            Field(
                description=(
                    "Target height in pixels. "
                    "If None, will be calculated based on width "
                    "and preserve aspect ratio"
                )
            ),
        ] = None,
        scale_factor: Annotated[
            Optional[float],
            Field(
                description=(
                    "Scale factor to resize the image "
                    "(e.g., 0.5 for half size, 2.0 for double size). "
                    "Overrides width and height if provided"
                )
            ),
        ] = None,
        interpolation: Annotated[
            Optional[str],
            Field(
                description=(
                    "Interpolation method: 'nearest', 'linear', 'area', "
                    "'cubic', 'lanczos'. If not provided, uses config default."
                )
            ),
        ] = None,
        output_path: Annotated[
            str,
            Field(
                description=(
                    "Full path to save the output image (must be a full path). "
                    "If not provided, will use input filename "
                    "with '_resized' suffix."
                )
            ),
        ] = None,
    ) -> str:
        """
        Resize an image using OpenCV.

        The function can resize an image in three ways:
        1. By specifying both width and height
        2. By specifying either width or height (preserving aspect ratio)
        3. By specifying a scale factor

        Returns:
            Path to the resized image
        """
        # Get configuration defaults
        config = get_config()

        # Use config default if interpolation not provided
        if interpolation is None:
            interpolation = config.resize.interpolation
            logger.info(f"Using config default interpolation: {interpolation}")

        logger.info(f"Resize tool requested for image: {input_path}, width: {width}, height: {height}, scale_factor: {scale_factor}, interpolation: {interpolation}")

        # Check if input file exists
        if not os.path.exists(input_path):
            logger.error(f"Input file not found: {input_path}")
            raise FileNotFoundError(f"Input file not found: {input_path}. Please provide a full path to the file.")
        logger.info(f"Input file found: {input_path}")

        # Generate output path if not provided
        if not output_path:
            file_name, file_ext = os.path.splitext(input_path)
            output_path = f"{file_name}_resized{file_ext}"
            logger.info(f"Output path not provided, generated: {output_path}")

        # Read the image using OpenCV
        logger.info(f"Reading image: {input_path}")
        img = cv2.imread(input_path)
        if img is None:
            logger.error(f"Failed to read image: {input_path}")
            raise ValueError(f"Failed to read image: {input_path}")
        logger.info(f"Image read successfully. Shape: {img.shape}")

        # Get original dimensions
        orig_height, orig_width = img.shape[:2]
        logger.debug(f"Original dimensions: {orig_width}x{orig_height}")

        # Determine interpolation method
        interpolation_methods = {
            "nearest": cv2.INTER_NEAREST,
            "linear": cv2.INTER_LINEAR,
            "area": cv2.INTER_AREA,
            "cubic": cv2.INTER_CUBIC,
            "lanczos": cv2.INTER_LANCZOS4,
        }

        if interpolation not in interpolation_methods:
            logger.error(f"Invalid interpolation method: {interpolation}")
            raise ValueError(
                f"Invalid interpolation method. Choose from: "
                f"{', '.join(interpolation_methods.keys())}"
            )

        interp = interpolation_methods[interpolation]
        logger.debug(f"Using interpolation method: {interpolation} ({interp})")

        # Calculate target dimensions
        if scale_factor is not None:
            # Resize by scale factor
```
*… cut: 42 more lines (see link)*

**`rotate`** — [src/imagesorcery_mcp/tools/rotate.py:14-86](https://github.com/sunriseapps/imagesorcery-mcp/blob/2f77957a0671a5cf30d90285c7024ae229d86917/src/imagesorcery_mcp/tools/rotate.py#L14-L86) — used by: `rotate`

```python
    @mcp.tool()
    def rotate(
        input_path: Annotated[str, Field(description="Full path to the input image (must be a full path)")],
        angle: Annotated[
            float,
            Field(
                description=(
                    "Angle of rotation in degrees (positive for counterclockwise)"
                )
            ),
        ],
        output_path: Annotated[
            str,
            Field(
                description=(
                    "Full path to save the output image (must be a full path). "
                    "If not provided, will use input filename "
                    "with '_rotated' suffix."
                )
            ),
        ] = None,
    ) -> str:
        """
        Rotate an image using imutils.rotate_bound function.

        The function rotates the image by the specified angle in degrees.
        Positive angles represent counterclockwise rotation.
        The rotate_bound function ensures the entire rotated image is visible
        by automatically adjusting the output image size.

        Returns:
            Path to the rotated image
        """
        logger.info(f"Rotate tool requested for image: {input_path} with angle: {angle} degrees")

        # Check if input file exists
        if not os.path.exists(input_path):
            logger.error(f"Input file not found: {input_path}")
            raise FileNotFoundError(f"Input file not found: {input_path}. Please provide a full path to the file.")
        logger.info(f"Input file found: {input_path}")

        # Generate output path if not provided
        if not output_path:
            file_name, file_ext = os.path.splitext(input_path)
            output_path = f"{file_name}_rotated{file_ext}"
            logger.info(f"Output path not provided, generated: {output_path}")

        # Read the image using OpenCV
        logger.info(f"Reading image: {input_path}")
        img = cv2.imread(input_path)
        if img is None:
            logger.error(f"Failed to read image: {input_path}")
            raise ValueError(f"Failed to read image: {input_path}")
        logger.info(f"Image read successfully. Shape: {img.shape}")

        # Rotate the image using imutils.rotate_bound
        logger.info(f"Rotating image by {angle} degrees")
        rotated_img = imutils.rotate_bound(img, angle)
        logger.info(f"Image rotated successfully. New shape: {rotated_img.shape}")

        # Create directory for output if it doesn't exist
        output_dir = os.path.dirname(output_path)
        if output_dir and not os.path.exists(output_dir):
            logger.info(f"Output directory does not exist, creating: {output_dir}")
            os.makedirs(output_dir)
            logger.info(f"Output directory created: {output_dir}")

        # Save the rotated image
        logger.info(f"Saving rotated image to: {output_path}")
        cv2.imwrite(output_path, rotated_img)
        logger.info(f"Rotated image saved successfully to: {output_path}")

        return output_path
```

### taylorwilsdon/google_workspace_mcp

- Repository: https://github.com/taylorwilsdon/google_workspace_mcp  
- Tested commit: [`54b1c56f7f99`](https://github.com/taylorwilsdon/google_workspace_mcp/tree/54b1c56f7f9912ce32681460d7ca38f9c2a37564)  
- License: MIT  
- Tools: `create_drive_file`, `download_chat_attachment`, `draft_gmail_message`, `import_to_google_doc`, `import_to_google_sheets`, `import_to_google_slides`, `send_gmail_message`, `update_drive_file`

**`get_credential`** — [auth/credential_store.py:177-217](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/auth/credential_store.py#L177-L217) — used by: `create_drive_file`, `download_chat_attachment`, `draft_gmail_message`, `import_to_google_doc`, `import_to_google_sheets`, `import_to_google_slides`, `send_gmail_message`, `update_drive_file`

```python
    def get_credential(self, user_email: str) -> Optional[Credentials]:
        """Get credentials from local JSON file."""
        creds_path = self._get_credential_path(user_email)

        if not os.path.exists(creds_path):
            logger.debug(f"No credential file found for {user_email} at {creds_path}")
            return None

        try:
            with open(creds_path, "r") as f:
                creds_data = json.load(f)

            # Parse expiry if present
            expiry = None
            if creds_data.get("expiry"):
                try:
                    expiry = datetime.fromisoformat(creds_data["expiry"])
                    # Ensure timezone-naive datetime for Google auth library compatibility
                    if expiry.tzinfo is not None:
                        expiry = expiry.replace(tzinfo=None)
                except (ValueError, TypeError) as e:
                    logger.warning(f"Could not parse expiry time for {user_email}: {e}")

            credentials = Credentials(
                token=creds_data.get("token"),
                refresh_token=creds_data.get("refresh_token"),
                token_uri=creds_data.get("token_uri"),
                client_id=creds_data.get("client_id"),
                client_secret=creds_data.get("client_secret"),
                scopes=creds_data.get("scopes"),
                expiry=expiry,
            )

            logger.debug(f"Loaded credentials for {user_email} from {creds_path}")
            return credentials

        except (IOError, json.JSONDecodeError, KeyError) as e:
            logger.error(
                f"Error loading credentials for {user_email} from {creds_path}: {e}"
            )
            return None
```

**`store_credential`** — [auth/credential_store.py:219-243](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/auth/credential_store.py#L219-L243) — used by: `create_drive_file`, `download_chat_attachment`, `draft_gmail_message`, `import_to_google_doc`, `import_to_google_sheets`, `import_to_google_slides`, `send_gmail_message`, `update_drive_file`

```python
    def store_credential(self, user_email: str, credentials: Credentials) -> bool:
        """Store credentials to local JSON file."""
        creds_path = self._get_credential_path(user_email)

        creds_data = {
            "token": credentials.token,
            "refresh_token": credentials.refresh_token,
            "token_uri": credentials.token_uri,
            "client_id": credentials.client_id,
            "client_secret": credentials.client_secret,
            "scopes": credentials.scopes,
            "expiry": credentials.expiry.isoformat() if credentials.expiry else None,
        }

        try:
            fd = os.open(str(creds_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(creds_data, f, indent=2)
            logger.info(f"Stored credentials for {user_email} to {creds_path}")
            return True
        except IOError as e:
            logger.error(
                f"Error storing credentials for {user_email} to {creds_path}: {e}"
            )
            return False
```

**`create_oauth_flow`** — [auth/google_auth.py:305-350](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/auth/google_auth.py#L305-L350) — used by: `create_drive_file`, `download_chat_attachment`, `draft_gmail_message`, `import_to_google_doc`, `import_to_google_sheets`, `import_to_google_slides`, `send_gmail_message`, `update_drive_file`

```python
def create_oauth_flow(
    scopes: List[str],
    redirect_uri: str,
    state: Optional[str] = None,
    code_verifier: Optional[str] = None,
    autogenerate_code_verifier: bool = True,
) -> Flow:
    """Creates an OAuth flow using environment variables or client secrets file."""
    flow_kwargs = {
        "scopes": scopes,
        "redirect_uri": redirect_uri,
        "state": state,
    }
    if code_verifier:
        flow_kwargs["code_verifier"] = code_verifier
        # Preserve the original verifier when re-creating the flow in callback.
        flow_kwargs["autogenerate_code_verifier"] = False
    else:
        # Generate PKCE code verifier for the initial auth flow.
        # google-auth-oauthlib's from_client_* helpers pass
        # autogenerate_code_verifier=None unless explicitly provided, which
        # prevents Flow from generating and storing a code_verifier.
        flow_kwargs["autogenerate_code_verifier"] = autogenerate_code_verifier

    # Try environment variables first
    env_config = load_client_secrets_from_env()
    if env_config:
        # Use client config directly
        flow = Flow.from_client_config(env_config, **flow_kwargs)
        logger.debug("Created OAuth flow from environment variables")
        return flow

    # Fall back to file-based config
    if not os.path.exists(CONFIG_CLIENT_SECRETS_PATH):
        raise FileNotFoundError(
            f"OAuth client secrets file not found at {CONFIG_CLIENT_SECRETS_PATH} and no environment variables set"
        )

    flow = Flow.from_client_secrets_file(
        CONFIG_CLIENT_SECRETS_PATH,
        **flow_kwargs,
    )
    logger.debug(
        f"Created OAuth flow from client secrets file: {CONFIG_CLIENT_SECRETS_PATH}"
    )
    return flow
```

**`start_auth_flow`** — [auth/google_auth.py:463-644](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/auth/google_auth.py#L463-L644) — used by: `create_drive_file`, `download_chat_attachment`, `draft_gmail_message`, `import_to_google_doc`, `import_to_google_sheets`, `import_to_google_slides`, `send_gmail_message`, `update_drive_file`

```python
async def start_auth_flow(
    user_google_email: Optional[str],
    service_name: str,  # e.g., "Google Calendar", "Gmail" for user messages
    redirect_uri: str,  # Added redirect_uri as a required parameter
    *,
    principal_source: Optional[str] = None,
) -> str:
    """
    Initiates the Google OAuth flow and returns an actionable message for the user.

    Args:
        user_google_email: The user's specified Google email, if provided.
        service_name: The name of the Google service requiring auth (for user messages).
        redirect_uri: The URI Google will redirect to after authorization.
        principal_source: Verified source of an enforced principal binding, if any.

    Returns:
        A formatted string containing guidance for the LLM/user.

    Raises:
        Exception: If the OAuth flow cannot be initiated.
    """
    if principal_source not in (None, "gateway_assertion"):
        raise ValueError(f"Unsupported OAuth principal source: {principal_source}")

    enforce_user_email_match = principal_source == "gateway_assertion"
    if enforce_user_email_match:
        user_google_email = normalize_principal_email(user_google_email)
        if not user_google_email:
            raise GoogleAuthenticationError(
                "Trusted-gateway OAuth flow requires a verified email principal."
            )

    initial_email_provided = bool(
        user_google_email
        and user_google_email.strip()
        and user_google_email.lower() != "default"
    )
    user_display_name = (
        f"{service_name} for '{user_google_email}'"
        if initial_email_provided
        else service_name
    )

    logger.info(
        f"[start_auth_flow] Initiating auth for {user_display_name} with scopes for enabled tools."
    )

    # Note: Caller should ensure OAuth callback is available before calling this function

    try:
        if "OAUTHLIB_INSECURE_TRANSPORT" not in os.environ and (
            "localhost" in redirect_uri or "127.0.0.1" in redirect_uri
        ):  # Use passed redirect_uri
            logger.warning(
                "OAUTHLIB_INSECURE_TRANSPORT not set. Setting it for localhost/local development."
            )
            os.environ["OAUTHLIB_INSECURE_TRANSPORT"] = "1"

        oauth_state = os.urandom(16).hex()
        current_scopes = get_current_scopes()

        flow = create_oauth_flow(
            scopes=current_scopes,  # Use scopes for enabled tools only
            redirect_uri=redirect_uri,  # Use passed redirect_uri
            state=oauth_state,
        )

        session_id = None
        try:
            session_id = get_fastmcp_session_id()
        except Exception as e:
            logger.debug(
                f"Could not retrieve FastMCP session ID for state binding: {e}"
            )

        prompt_type = await _determine_oauth_prompt(
            user_google_email=user_google_email,
            required_scopes=current_scopes,
            session_id=session_id,
        )
        # Add login_hint if email provided so Google pre-selects the right account
        auth_kwargs = {"access_type": "offline", "prompt": prompt_type}
        if initial_email_provided:
            auth_kwargs["login_hint"] = user_google_email
        auth_url, _ = flow.authorization_url(**auth_kwargs)

        browser_opened = False
        should_open_browser = (
            get_transport_mode() == "stdio" and not is_oauth21_enabled()
        )
        if should_open_browser:
            # Only legacy stdio runs on the user's workstation. HTTP/OAuth 2.1
            # deployments may be remote, so opening a server-side browser is wrong.
            try:
                browser_opened = await asyncio.to_thread(webbrowser.open, auth_url)
                if browser_opened:
                    logger.info("Opened auth URL in browser automatically")
                else:
                    logger.info(
                        "webbrowser.open() reported failure (likely headless environment); "
                        "falling back to displaying URL"
                    )
            except Exception as e:
                logger.warning(f"Could not open browser automatically: {e}")

        store = get_oauth21_session_store()
        store.store_oauth_state(
            oauth_state,
            session_id=session_id,
            code_verifier=flow.code_verifier,
            expected_user_email=(
                user_google_email if enforce_user_email_match else None
            ),
            enforce_user_email_match=enforce_user_email_match,
            principal_source=principal_source,
        )

        logger.info(
            f"Auth flow started for {user_display_name}. State: {oauth_state[:8]}... "
```
*… cut: 62 more lines (see link)*

**`get_credentials`** — [auth/google_auth.py:942-1248](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/auth/google_auth.py#L942-L1248) — used by: `create_drive_file`, `download_chat_attachment`, `draft_gmail_message`, `import_to_google_doc`, `import_to_google_sheets`, `import_to_google_slides`, `send_gmail_message`, `update_drive_file`

```python
def get_credentials(
    user_google_email: Optional[str],  # Can be None if relying on session_id
    required_scopes: List[str],
    client_secrets_path: Optional[str] = None,
    credentials_base_dir: str = DEFAULT_CREDENTIALS_DIR,
    session_id: Optional[str] = None,
) -> Optional[Credentials]:
    """
    Retrieves stored credentials, prioritizing OAuth 2.1 store, then session, then file. Refreshes if necessary.
    If credentials are loaded from file and a session_id is present, they are cached in the session.
    In single-user mode, bypasses session mapping. If user_google_email is provided, only credentials
    for that email are used and the function returns None instead of falling back to any available
    credentials. If user_google_email is not provided, any available credentials may be used.

    Args:
        user_google_email: Optional user's Google email.
        required_scopes: List of scopes the credentials must have.
        client_secrets_path: Optional path to client secrets (legacy; refresh uses embedded client info).
        credentials_base_dir: Base directory for credential files.
        session_id: Optional MCP session ID.

    Returns:
        Valid Credentials object or None.
    """
    skip_session_cache = False
    # First, try OAuth 2.1 session store if we have a session_id (FastMCP session)
    if session_id:
        try:
            store = get_oauth21_session_store()

            session_user = store.get_user_by_mcp_session(session_id)
            if user_google_email and session_user and session_user != user_google_email:
                logger.info(
                    f"[get_credentials] Session user {session_user} doesn't match requested {user_google_email}; "
                    "skipping session store"
                )
                skip_session_cache = True
            else:
                # Try to get credentials by MCP session
                credentials = store.get_credentials_by_mcp_session(session_id)
                if credentials:
                    logger.info(
                        f"[get_credentials] Found OAuth 2.1 credentials for MCP session {session_id}"
                    )

                    # Refresh invalid credentials before checking scopes
                    if (not credentials.valid) and credentials.refresh_token:
                        try:
                            credentials.refresh(Request())
                            logger.info(
                                f"[get_credentials] Refreshed OAuth 2.1 credentials for session {session_id}"
                            )
                            # Update stored credentials
                            user_email = store.get_user_by_mcp_session(session_id)
                            if user_email:
                                # Persist to file so rotated refresh tokens survive restarts
                                persist_succeeded = True
                                if not is_stateless_mode():
                                    try:
                                        credential_store = get_credential_store()
                                        persist_succeeded = (
                                            credential_store.store_credential(
                                                user_email, credentials
                                            )
                                        )
                                        if not persist_succeeded:
                                            logger.warning(
                                                "[get_credentials] Credential store rejected refreshed OAuth 2.1 credentials for user %s; skipping session update.",
                                                user_email,
                                            )
                                    except Exception as persist_error:
                                        persist_succeeded = False
                                        logger.warning(
                                            f"[get_credentials] Failed to persist refreshed OAuth 2.1 credentials for user {user_email}: {persist_error}"
                                        )

                                if not persist_succeeded and not is_stateless_mode():
                                    logger.warning(
                                        "[get_credentials] Refreshed OAuth 2.1 credentials for user %s were not persisted; discarding in-memory refresh result.",
                                        user_email,
                                    )
                                    return None

                                if persist_succeeded or is_stateless_mode():
                                    store.store_session(
                                        user_email=user_email,
                                        access_token=credentials.token,
                                        refresh_token=credentials.refresh_token,
                                        token_uri=credentials.token_uri,
                                        client_id=credentials.client_id,
                                        client_secret=credentials.client_secret,
                                        scopes=credentials.scopes,
                                        expiry=credentials.expiry,
                                        mcp_session_id=session_id,
                                        issuer="https://accounts.google.com",
                                    )
                        except Exception as e:
                            logger.error(
                                f"[get_credentials] Failed to refresh OAuth 2.1 credentials: {e}"
                            )
                            return None

                    # Check scopes after refresh so stale metadata doesn't block valid tokens
                    if not has_required_scopes(credentials.scopes, required_scopes):
                        logger.warning(
                            f"[get_credentials] OAuth 2.1 credentials lack required scopes. Need: {required_scopes}, Have: {credentials.scopes}"
                        )
                        return None

                    if credentials.valid:
                        return credentials

                    return None
        except ImportError:
            pass  # OAuth 2.1 store not available
        except Exception as e:
            logger.debug(f"[get_credentials] Error checking OAuth 2.1 store: {e}")

    # Check for single-user mode
    if os.getenv("MCP_SINGLE_USER_MODE") == "1":
```
*… cut: 187 more lines (see link)*

**`get_authenticated_google_service`** — [auth/google_auth.py:1292-1439](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/auth/google_auth.py#L1292-L1439) — used by: `create_drive_file`, `download_chat_attachment`, `draft_gmail_message`, `import_to_google_doc`, `import_to_google_sheets`, `import_to_google_slides`, `send_gmail_message`, `update_drive_file`

```python
async def get_authenticated_google_service(
    service_name: str,  # "gmail", "calendar", "drive", "docs"
    version: str,  # "v1", "v3"
    tool_name: str,  # For logging/debugging
    user_google_email: str,  # Required - no more Optional
    required_scopes: List[str],
    session_id: Optional[str] = None,  # Session context for logging
) -> tuple[Any, str]:
    """
    Centralized Google service authentication for all MCP tools.
    Returns (service, user_email) on success or raises GoogleAuthenticationError.

    Args:
        service_name: The Google service name ("gmail", "calendar", "drive", "docs")
        version: The API version ("v1", "v3", etc.)
        tool_name: The name of the calling tool (for logging/debugging)
        user_google_email: The user's Google email address (required)
        required_scopes: List of required OAuth scopes

    Returns:
        tuple[service, user_email] on success

    Raises:
        GoogleAuthenticationError: When authentication is required or fails
    """

    # Try to get FastMCP session ID if not provided
    if not session_id:
        try:
            # First try context variable (works in async context)
            session_id = get_fastmcp_session_id()
            if session_id:
                logger.debug(
                    f"[{tool_name}] Got FastMCP session ID from context: {session_id}"
                )
            else:
                logger.debug(
                    f"[{tool_name}] Context variable returned None/empty session ID"
                )
        except Exception as e:
            logger.debug(
                f"[{tool_name}] Could not get FastMCP session from context: {e}"
            )

        # Fallback to direct FastMCP context if context variable not set
        if not session_id and get_fastmcp_context:
            try:
                fastmcp_ctx = get_fastmcp_context()
                if fastmcp_ctx and hasattr(fastmcp_ctx, "session_id"):
                    session_id = fastmcp_ctx.session_id
                    logger.debug(
                        f"[{tool_name}] Got FastMCP session ID directly: {session_id}"
                    )
                else:
                    logger.debug(
                        f"[{tool_name}] FastMCP context exists but no session_id attribute"
                    )
            except Exception as e:
                logger.debug(
                    f"[{tool_name}] Could not get FastMCP context directly: {e}"
                )

        # Final fallback: log if we still don't have session_id
        if not session_id:
            logger.warning(
                f"[{tool_name}] Unable to obtain FastMCP session ID from any source"
            )

    logger.info(
        f"[{tool_name}] Attempting to get authenticated {service_name} service. Email: '{user_google_email}', Session: '{session_id}'"
    )

    # Validate email format
    if not user_google_email or "@" not in user_google_email:
        error_msg = f"Authentication required for {tool_name}. No valid 'user_google_email' provided. Please provide a valid Google email address."
        logger.info(f"[{tool_name}] {error_msg}")
        raise GoogleAuthenticationError(error_msg)

    credentials = await asyncio.to_thread(
        get_credentials,
        user_google_email=user_google_email,
        required_scopes=required_scopes,
        client_secrets_path=CONFIG_CLIENT_SECRETS_PATH,
        session_id=session_id,  # Pass through session context
    )

    if not credentials or not credentials.valid:
        logger.warning(
            f"[{tool_name}] No valid credentials. Email: '{user_google_email}'."
        )
        logger.info(
            f"[{tool_name}] Valid email '{user_google_email}' provided, initiating auth flow."
        )

        redirect_uri = get_oauth_redirect_uri()
        # Only stdio legacy OAuth depends on the standalone callback server; the
        # helper no-ops in other transports and binds the port lazily (#832).
        from auth.oauth_callback_server import ensure_stdio_oauth_callback_available

        success, error_msg = await asyncio.to_thread(
            ensure_stdio_oauth_callback_available
        )
        if not success:
            error_detail = f" ({error_msg})" if error_msg else ""
            raise GoogleAuthenticationError(
                f"Cannot initiate OAuth flow - callback server unavailable{error_detail}"
            )

        # Generate auth URL and raise exception with it
        auth_response = await start_auth_flow(
            user_google_email=user_google_email,
            service_name=f"Google {service_name.title()}",
            redirect_uri=redirect_uri,
            principal_source=(
                "gateway_assertion" if is_trust_gateway_identity() else None
            ),
        )

        # Extract the auth URL from the response and raise with it
        raise GoogleAuthenticationError(auth_response)
```
*… cut: 28 more lines (see link)*

**`start`** — [auth/oauth_callback_server.py:244-337](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/auth/oauth_callback_server.py#L244-L337) — used by: `create_drive_file`, `download_chat_attachment`, `draft_gmail_message`, `import_to_google_doc`, `import_to_google_sheets`, `import_to_google_slides`, `send_gmail_message`, `update_drive_file`

```python
    def start(self) -> tuple[bool, str]:
        """
        Start the minimal OAuth server.

        Returns:
            Tuple of (success: bool, error_message: str)
        """
        if self.is_running:
            if self.is_actually_running():
                logger.info("Minimal OAuth server is already running")
                return True, ""
            else:
                logger.warning(
                    "Minimal OAuth server was marked running but port is not responding. Restarting."
                )
                self.stop()
                self.server = None
                self.server_thread = None

        # Check if port is available
        # Extract hostname from base_uri (e.g., "http://localhost" -> "localhost")
        try:
            parsed_uri = urlparse(self.base_uri)
            hostname = parsed_uri.hostname or "localhost"
        except Exception:
            hostname = "localhost"

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind((hostname, self.port))
        except OSError as exc:
            if (
                exc.errno == errno.EADDRINUSE
                and self._callback_endpoint_looks_like_workspace(hostname)
            ):
                logger.info(
                    "OAuth callback server already available on %s:%s; reusing existing listener",
                    hostname,
                    self.port,
                )
                self.is_running = True
                self._reusing_external_listener = True
                return True, ""
            error_msg = f"Port {self.port} is already in use on {hostname}. Cannot start minimal OAuth server."
            logger.error(error_msg)
            return False, error_msg

        self._reusing_external_listener = False

        def run_server():
            """Run the server in a separate thread."""
            try:
                config = uvicorn.Config(
                    self.app,
                    host=hostname,
                    port=self.port,
                    log_level="warning",
                    access_log=False,
                    # Match FastMCP's own uvicorn config: uvicorn's "auto"
                    # default resolves to the deprecated legacy-websockets
                    # implementation whenever `websockets` is installed.
                    ws="websockets-sansio",
                )
                self.server = uvicorn.Server(config)
                asyncio.run(self.server.serve())

            except Exception as e:
                logger.error(f"Minimal OAuth server error: {e}", exc_info=True)
                self.is_running = False

        # Start server in background thread
        self.server_thread = threading.Thread(target=run_server, daemon=True)
        self.server_thread.start()

        # Wait for server to start
        max_wait = 3.0
        start_time = time.time()
        while time.time() - start_time < max_wait:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    result = s.connect_ex((hostname, self.port))
                    if result == 0:
                        self.is_running = True
                        logger.info(
                            f"Minimal OAuth server started on {hostname}:{self.port}"
                        )
                        return True, ""
            except Exception:
                pass
            time.sleep(0.1)

        error_msg = f"Failed to start minimal OAuth server on {hostname}:{self.port} - server did not respond within {max_wait}s"
        logger.error(error_msg)
        return False, error_msg
```

**`_get_configured_user_google_email`** — [auth/service_decorator.py:85-87](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/auth/service_decorator.py#L85-L87) — used by: `create_drive_file`, `download_chat_attachment`, `draft_gmail_message`, `import_to_google_doc`, `import_to_google_sheets`, `import_to_google_slides`, `send_gmail_message`, `update_drive_file`

```python
def _get_configured_user_google_email() -> Optional[str]:
    """Return the configured default user email, preferring the live environment."""
    return os.getenv("USER_GOOGLE_EMAIL") or _ENV_USER_EMAIL
```

**`save_attachment_bytes`** — [core/attachment_storage.py:132-178](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/core/attachment_storage.py#L132-L178) — used by: `download_chat_attachment`

```python
    def save_attachment_bytes(
        self,
        file_bytes: bytes,
        filename: Optional[str] = None,
        mime_type: Optional[str] = None,
    ) -> SavedAttachment:
        """Save an already-decoded attachment without a base64 round trip."""
        _ensure_storage_dir()

        file_id = str(uuid.uuid4())
        save_name = _build_save_name(file_id, filename, mime_type)

        # Save file with restrictive permissions (sensitive email/drive content)
        file_path = STORAGE_DIR / save_name
        try:
            fd = os.open(
                file_path,
                os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0),
                0o600,
            )
            try:
                total_written = 0
                data_len = len(file_bytes)
                data_view = memoryview(file_bytes)
                while total_written < data_len:
                    written = os.write(fd, data_view[total_written:])
                    if written == 0:
                        raise OSError(
                            "os.write returned 0 bytes; could not write attachment data"
                        )
                    total_written += written
            finally:
                os.close(fd)
            logger.info(
                f"Saved attachment file_id={file_id} filename={filename or save_name} "
                f"({len(file_bytes)} bytes) to {file_path}"
            )
        except Exception as e:
            logger.error(
                f"Failed to save attachment file_id={file_id} "
                f"filename={filename or save_name} to {file_path}: {e}"
            )
            raise

        return self._record(
            file_id, file_path, save_name, filename, mime_type, len(file_bytes)
        )
```

**`sweep_expired`** — [core/attachment_storage.py:326-359](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/core/attachment_storage.py#L326-L359) — used by: `download_chat_attachment`, `draft_gmail_message`, `send_gmail_message`

```python
    def sweep_expired(self) -> int:
        """Remove files older than the expiration window based on mtime."""
        cutoff = time.time() - self.expiration_seconds
        swept: set[str] = set()

        try:
            if not STORAGE_DIR.exists():
                return 0

            for path in STORAGE_DIR.iterdir():
                try:
                    if not path.is_file():
                        continue
                    if path.stat().st_mtime >= cutoff:
                        continue
                    path.unlink()
                except OSError as e:
                    logger.warning(f"Failed to remove expired attachment {path}: {e}")
                    continue
                swept.add(str(path))
        except OSError as e:
            logger.warning(f"Failed to scan attachment storage {STORAGE_DIR}: {e}")

        if swept:
            stale_ids = [
                file_id
                for file_id, metadata in self._metadata.items()
                if metadata["file_path"] in swept
            ]
            for file_id in stale_ids:
                del self._metadata[file_id]
            logger.info(f"Swept {len(swept)} expired attachment(s) from {STORAGE_DIR}")

        return len(swept)
```

**`download_http_url_bytes`** — [core/file_limits.py:281-334](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/core/file_limits.py#L281-L334) — used by: `download_chat_attachment`

```python
async def download_http_url_bytes(
    url: str,
    *,
    headers: Optional[dict[str, str]] = None,
    method: str = "GET",
    file_name: Optional[str] = None,
    file_id: Optional[str] = None,
    web_view_link: Optional[str] = None,
    kind: str = "file",
    max_bytes: Optional[int] = None,
) -> bytes:
    """Download ``url`` into memory, honoring ``WORKSPACE_MCP_MAX_FILE_BYTES``.

    When a cap is set, streams and aborts on Content-Length or mid-body.
    Raises ``FileTooLargeError`` when over the limit, or
    ``httpx.HTTPStatusError`` for non-2xx responses.
    """
    limit = get_max_file_bytes() if max_bytes is None else max_bytes
    req_headers = dict(headers or {})
    timeout = httpx.Timeout(120.0, connect=30.0)
    method = method.upper()

    if limit is not None:
        # googleapiclient media requests advertise gzip by default. httpx then
        # reports the compressed Content-Length but yields decompressed chunks,
        # making the two size checks use different units and allowing the
        # decoder to allocate far beyond the cap before a chunk is yielded.
        req_headers = {
            key: value
            for key, value in req_headers.items()
            if key.lower() != "accept-encoding"
        }
        req_headers["Accept-Encoding"] = "identity"

    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        if limit is None:
            resp = await client.request(method, url, headers=req_headers)
            if resp.status_code >= 400:
                raise _http_status_error(resp)
            return resp.content

        async with client.stream(method, url, headers=req_headers) as resp:
            if resp.status_code >= 400:
                error_limit = max(1, min(_MAX_ERROR_BODY_BYTES, limit))
                error_body = await _read_bounded_error_body(resp, limit=error_limit)
                raise _http_status_error(resp, content=error_body)
            return await _accumulate_capped_stream(
                resp,
                limit=limit,
                file_name=file_name,
                file_id=file_id,
                web_view_link=web_view_link,
                kind=kind,
            )
```

**`ssrf_safe_stream`** — [core/http_utils.py:243-335](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/core/http_utils.py#L243-L335) — used by: `create_drive_file`, `draft_gmail_message`, `import_to_google_doc`, `import_to_google_sheets`, `import_to_google_slides`, `send_gmail_message`, `update_drive_file`

```python
@asynccontextmanager
async def ssrf_safe_stream(
    url: str,
    *,
    timeout: httpx.Timeout = httpx.Timeout(30.0, connect=5.0),
) -> AsyncIterator[httpx.Response]:
    """
    SSRF-safe streaming fetch: validates each redirect target against private
    networks, then streams the final response body without buffering it all
    in memory.

    Usage::

        async with ssrf_safe_stream(file_url) as resp:
            async for chunk in resp.aiter_bytes(chunk_size=256 * 1024):
                ...
    """
    max_redirects = 10
    current_url = url

    # Resolve redirects manually so every hop is SSRF-validated
    for _ in range(max_redirects):
        parsed = urlparse(current_url)
        redacted_url = redact_url(current_url)
        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"Only http:// and https:// are supported: {redacted_url}")
        if not parsed.hostname:
            raise ValueError(f"Invalid URL: missing hostname ({redacted_url})")

        resolved_ips = await validate_url_not_internal(current_url)
        host_header = format_host_header(parsed.hostname, parsed.scheme, parsed.port)

        last_error: Optional[Exception] = None
        resp: Optional[httpx.Response] = None
        for resolved_ip in resolved_ips:
            pinned_url = build_pinned_url(parsed, resolved_ip)
            client = httpx.AsyncClient(
                follow_redirects=False, trust_env=False, timeout=timeout
            )
            try:
                request = client.build_request(
                    "GET",
                    pinned_url,
                    headers={"Host": host_header},
                    extensions={"sni_hostname": parsed.hostname},
                )
                resp = await client.send(request, stream=True)
                break
            except httpx.HTTPError as exc:
                last_error = exc
                await client.aclose()
                logger.warning(
                    f"[ssrf_safe_stream] Failed via IP {resolved_ip} for "
                    f"{parsed.hostname}: {exc.__class__.__name__}"
                )
            except Exception:
                await client.aclose()
                raise

        if resp is None:
            raise SSRFFetchError(
                f"Failed to fetch URL after trying {len(resolved_ips)} validated IP(s): "
                f"{redacted_url}"
            ) from last_error

        if resp.status_code in (301, 302, 303, 307, 308):
            location = resp.headers.get("location")
            await resp.aclose()
            await client.aclose()
            if not location:
                raise SSRFFetchError(
                    f"Redirect with no Location header from {redacted_url}"
                )
            location = urljoin(current_url, location)
            redirect_parsed = urlparse(location)
            if redirect_parsed.scheme not in ("http", "https"):
                raise ValueError(
                    f"Redirect to disallowed scheme: {redirect_parsed.scheme}"
                )
            current_url = location
            continue

        # Non-redirect — yield the streaming response
        try:
            yield resp
        finally:
            await resp.aclose()
            await client.aclose()
        return

    raise SSRFFetchError(
        f"Too many redirects (max {max_redirects}) fetching {redact_url(url)}"
    )
```

**`_get_allowed_file_dirs`** — [core/utils.py:148-168](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/core/utils.py#L148-L168) — used by: `create_drive_file`, `draft_gmail_message`, `import_to_google_doc`, `import_to_google_sheets`, `import_to_google_slides`, `send_gmail_message`, `update_drive_file`

```python
def _get_allowed_file_dirs() -> list[Path]:
    """Return the list of directories from which local file access is permitted."""
    from core.attachment_storage import STORAGE_DIR

    allowed_dirs: list[Path] = [STORAGE_DIR]
    env_val = os.environ.get(_ALLOWED_FILE_DIRS_ENV)
    if env_val:
        allowed_dirs.extend(
            Path(p_stripped).expanduser().resolve()
            for p in env_val.split(os.pathsep)
            if (p_stripped := p.strip())
        )

    unique_dirs: list[Path] = []
    seen: set[Path] = set()
    for path in allowed_dirs:
        if path in seen:
            continue
        seen.add(path)
        unique_dirs.append(path)
    return unique_dirs
```

**`download_chat_attachment`** — [gchat/chat_tools.py:652-795](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/gchat/chat_tools.py#L652-L795) — used by: `download_chat_attachment`

```python
@server.tool(
    title="Download Chat Attachment",
    annotations=ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=True,
    ),
)
@handle_http_errors("download_chat_attachment", is_read_only=True, service_type="chat")
@require_google_service("chat", "chat_read")
async def download_chat_attachment(
    service,
    user_google_email: str,
    message_id: str,
    attachment_index: int = 0,
) -> str:
    """
    Downloads an attachment from a Google Chat message and saves it to local disk.

    In stdio mode, returns the local file path for direct access.
    In HTTP mode, returns a temporary download URL (valid for 1 hour).

    Args:
        message_id: The message resource name (e.g. spaces/X/messages/Y).
        attachment_index: Zero-based index of the attachment to download (default 0).

    Returns:
        str: Attachment metadata with either a local file path or download URL.
    """
    logger.info(
        f"[download_chat_attachment] Message: '{message_id}', Index: {attachment_index}"
    )

    # Fetch the message to get attachment metadata
    msg = await asyncio.to_thread(
        service.spaces().messages().get(name=message_id).execute
    )

    attachments = msg.get("attachment", [])
    if not attachments:
        return f"No attachments found on message {message_id}."

    if attachment_index < 0 or attachment_index >= len(attachments):
        return (
            f"Invalid attachment_index {attachment_index}. "
            f"Message has {len(attachments)} attachment(s) (0-{len(attachments) - 1})."
        )

    att = attachments[attachment_index]
    filename = att.get("contentName", "attachment")
    content_type = att.get("contentType", "application/octet-stream")
    source = att.get("source", "")

    # The media endpoint needs attachmentDataRef.resourceName (e.g.
    # "spaces/S/attachments/A"), NOT the attachment name which includes
    # the /messages/ segment and causes 400 errors.
    media_resource = att.get("attachmentDataRef", {}).get("resourceName", "")
    att_name = att.get("name", "")

    logger.info(
        f"[download_chat_attachment] Downloading '{filename}' ({content_type}), "
        f"source={source}, mediaResource={media_resource}, name={att_name}"
    )

    # Download the attachment binary data via the Chat API media endpoint.
    # Prefer httpx + Bearer token: MediaIoBaseDownload / AuthorizedHttp fail in
    # OAuth 2.1 (no refresh_token). The attachment's downloadUri points to
    # chat.google.com which requires browser cookies.
    if not media_resource and not att_name:
        return f"No resource name available for attachment '{filename}'."

    # Prefer attachmentDataRef.resourceName for the media endpoint
    resource_name = media_resource or att_name
    download_url = f"https://chat.googleapis.com/v1/media/{resource_name}?alt=media"

    try:
        access_token = service._http.credentials.token
        file_bytes = await download_http_url_bytes(
            download_url,
            headers={"Authorization": f"Bearer {access_token}"},
            file_name=filename,
            kind="attachment",
        )
    except FileTooLargeError as e:
        return str(e)
    except httpx.HTTPStatusError as e:
        body = (e.response.text or "")[:500]
        return (
            f"Failed to download attachment '{filename}': "
            f"HTTP {e.response.status_code} from {download_url}\n{body}"
        )
    except Exception as e:
        return f"Failed to download attachment '{filename}': {e}"

    size_bytes = len(file_bytes)
    size_kb = size_bytes / 1024

    # Check if we're in stateless mode (can't save files)
    from auth.oauth_config import is_stateless_mode

    if is_stateless_mode():
        # 75 input bytes encode to at most 100 base64 characters; do not encode
        # the entire attachment merely to return a short preview.
        b64_preview = base64.urlsafe_b64encode(file_bytes[:75]).decode("utf-8")[:100]
        return "\n".join(
            [
                f"Attachment downloaded: {filename} ({content_type})",
                f"Size: {size_kb:.1f} KB ({size_bytes} bytes)",
                "",
                "Stateless mode: File storage disabled.",
                f"Base64 preview: {b64_preview}...",
            ]
        )

    # Save to local disk
    from core.attachment_storage import get_attachment_storage, get_attachment_url
    from core.config import get_transport_mode

    storage = get_attachment_storage()
```
*… cut: 24 more lines (see link)*

**`_resolve_import_media`** — [gdrive/drive_helpers.py:771-933](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/gdrive/drive_helpers.py#L771-L933) — used by: `import_to_google_doc`, `import_to_google_sheets`, `import_to_google_slides`, `update_drive_file`

```python
async def _resolve_import_media(
    *,
    tool_name: str,
    file_name: str,
    content: Optional[str],
    file_path: Optional[str],
    file_url: Optional[str],
    source_format: Optional[str],
    base64_content: Optional[str] = None,
    base64_sha256: Optional[str] = None,
    format_map: Optional[Dict[str, str]] = None,
    passthrough_mime_type: Optional[str] = None,
) -> Tuple[MediaIoBaseUpload, str, Optional[BinaryIO]]:
    """
    Resolve a content source into an upload ``MediaIoBaseUpload`` and source MIME type.

    Exactly one of ``content``, ``file_path``, ``file_url``, or
    ``base64_content`` must be provided.
    The source bytes are uploaded with their *source* MIME type so the Drive API can
    convert them into the destination Google Apps format. ``format_map`` is the
    extension → source MIME allowlist used for detection and validation.

    Pass ``passthrough_mime_type`` instead of ``format_map`` for non-Google targets
    (a raw .md, .txt, .pdf, ...): there is nothing to convert, so the bytes upload
    verbatim under that MIME type and no source allowlist applies.

    Returns ``(media, source_mime_type, closeable)``; when the source is a remote URL,
    ``closeable`` is the download stream the caller must close after upload (else None).
    """
    source_count = sum(
        1 for x in (content, file_path, file_url, base64_content) if x is not None
    )
    if source_count == 0:
        raise ValueError(
            "You must provide one of: 'content', 'file_path', 'file_url', or "
            "'base64_content'."
        )
    if source_count > 1:
        raise ValueError(
            "Provide only one of: 'content', 'file_path', 'file_url', or "
            "'base64_content'."
        )
    if base64_sha256 is not None and base64_content is None:
        raise ValueError("'base64_sha256' can only be used with 'base64_content'.")

    # Determine source MIME type from the explicit hint or auto-detection.
    if passthrough_mime_type:
        source_mime_type = passthrough_mime_type
    elif source_format:
        format_key = f".{source_format.lower().lstrip('.')}"
        if format_key not in format_map:
            raise ValueError(
                f"Unsupported source_format: '{source_format}'. "
                f"Supported: {', '.join(ext.lstrip('.') for ext in format_map.keys())}"
            )
        source_mime_type = format_map[format_key]
    else:
        detection_name = file_path or file_name
        if file_url is not None:
            detection_name = urlparse(file_url).path or file_url
        source_mime_type = _detect_source_format(detection_name, content, format_map)

    logger.info(f"[{tool_name}] Detected source MIME type: {source_mime_type}")

    file_data: bytes
    remote_file_data: Optional[BinaryIO] = None

    if content is not None:
        if not _is_text_like_mime_type(source_mime_type):
            raise ValueError(
                f"[{tool_name}] 'content' is only valid for text-based source formats, "
                f"but the source resolves to '{source_mime_type}' (a binary format). "
                f"Provide a 'file_path' or 'file_url' for binary formats instead."
            )
        file_data = content.encode("utf-8")
        logger.info(f"[{tool_name}] Using content: {len(file_data)} bytes")

    elif base64_content is not None:
        file_data = _decode_base64_upload(
            base64_content,
            tool_name=tool_name,
            mime_type=source_mime_type,
            expected_sha256=base64_sha256,
        )
        logger.info(
            f"[{tool_name}] Decoded inline binary content: {len(file_data)} bytes"
        )

    elif file_path is not None:
        parsed_url = urlparse(file_path)
        if parsed_url.scheme == "file":
            raw_path = parsed_url.path or ""
            netloc = parsed_url.netloc
            if netloc and netloc.lower() != "localhost":
                raw_path = f"//{netloc}{raw_path}"
            actual_path = url2pathname(raw_path)
        elif parsed_url.scheme == "":
            actual_path = file_path
        else:
            raise ValueError(
                f"file_path should be a local path or file:// URL, got: {file_path}"
            )

        path_obj = validate_file_path(actual_path)
        if not path_obj.exists():
            raise FileNotFoundError(f"File not found: {actual_path}")
        if not path_obj.is_file():
            raise ValueError(f"Path is not a file: {actual_path}")

        file_data = await asyncio.to_thread(path_obj.read_bytes)
        logger.info(f"[{tool_name}] Read local file: {len(file_data)} bytes")

        # Re-detect from the real file extension when no explicit hint was given.
        if not source_format and not passthrough_mime_type:
            source_mime_type = _detect_source_format(actual_path, None, format_map)

    else:  # file_url is not None
        parsed_url = urlparse(file_url)
        if parsed_url.scheme not in ("http", "https"):
            raise ValueError(f"file_url must be http:// or https://, got: {file_url}")
```
*… cut: 43 more lines (see link)*

**`create_drive_file`** — [gdrive/drive_tools.py:988-1311](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/gdrive/drive_tools.py#L988-L1311) — used by: `create_drive_file`

```python
@server.tool(
    title="Create Drive File",
    annotations=ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=True,
    ),
)
@handle_http_errors("create_drive_file", service_type="drive")
@require_google_service("drive", "drive_file")
async def create_drive_file(
    service,
    user_google_email: str,
    file_name: str,
    content: Optional[str] = None,  # Now explicitly Optional
    folder_id: str = "root",
    mime_type: str = "text/plain",
    fileUrl: Optional[str] = None,  # Now explicitly Optional
    base64_content: Optional[str] = None,
    content_mime_type: Optional[str] = None,
    base64_sha256: Optional[str] = None,
) -> str:
    """
    Creates a new file in Google Drive, supporting creation within shared drives.
    Accepts direct text content, inline base64 bytes, or a fileUrl to fetch content from.
    This stores the supplied bytes without converting them to Google Docs, Sheets, or
    Slides. Use the matching import_to_google_* tool for Google-native conversion.

    Args:
        user_google_email (str): The user's Google email address. Required.
        file_name (str): The name for the new file.
        content (Optional[str]): If provided, the content to write to the file.
        folder_id (str): The ID of the parent folder. Defaults to 'root'. For shared drives, this must be a folder ID within the shared drive.
        mime_type (str): The MIME type of the file. Defaults to 'text/plain'.
        fileUrl (Optional[str]): If provided, fetches the file content from this URL. Supports file://, http://, and https:// protocols.
        base64_content (Optional[str]): Standard base64-encoded file bytes.
        content_mime_type (Optional[str]): MIME type for base64_content uploads.
        base64_sha256 (Optional[str]): Expected SHA-256 of decoded base64_content. Recommended for binary payload integrity checks.

    Returns:
        str: Confirmation message of the successful file creation with file link.
    """
    logger.info(
        f"[create_drive_file] Invoked. Email: '{user_google_email}', "
        f"file_name_len={len(file_name) if file_name else 0}, Folder ID: {folder_id}, "
        f"has_fileUrl={bool(fileUrl)}"
    )
    logger.debug(f"[create_drive_file] File Name: {file_name}")

    mime_type = mime_type.strip().lower()
    if content_mime_type is not None:
        content_mime_type = content_mime_type.strip().lower()

    has_existing_content_source = content is not None or bool(fileUrl)
    if (
        not has_existing_content_source
        and base64_content is None
        and mime_type != FOLDER_MIME_TYPE
    ):
        raise ValueError(
            "You must provide one of 'content', 'fileUrl', or 'base64_content'."
        )
    if base64_content is not None and has_existing_content_source:
        raise ValueError("'base64_content' cannot be used with 'content' or 'fileUrl'.")
    if content_mime_type is not None and base64_content is None:
        raise ValueError("'content_mime_type' can only be used with 'base64_content'.")
    if base64_content is not None and not content_mime_type:
        raise ValueError("'content_mime_type' is required when using 'base64_content'.")
    if base64_sha256 is not None and base64_content is None:
        raise ValueError("'base64_sha256' can only be used with 'base64_content'.")
    if base64_content is not None and (
        mime_type.startswith(GOOGLE_APPS_MIME_PREFIX)
        or content_mime_type.startswith(GOOGLE_APPS_MIME_PREFIX)
    ):
        raise ValueError(
            "Google-native files cannot be created from inline binary bytes with "
            "create_drive_file. Use import_to_google_doc, import_to_google_sheets, "
            "or import_to_google_slides so Drive receives separate source and target "
            "MIME types."
        )

    if mime_type == FOLDER_MIME_TYPE:
        if base64_content is not None or content is not None or bool(fileUrl):
            raise ValueError(
                "Folders cannot contain file content. Remove 'content', "
                "'base64_content', and 'fileUrl' when creating a folder, "
                "or use a different mime_type."
            )
        return await _create_drive_folder_impl(
            service, user_google_email, file_name, folder_id
        )

    file_data = None
    if base64_content is not None:
        file_data = _decode_base64_upload(
            base64_content,
            tool_name="create_drive_file",
            mime_type=content_mime_type,
            expected_sha256=base64_sha256,
        )

    resolved_folder_id = await resolve_folder_id(service, folder_id)

    file_metadata = {
        "name": file_name,
        "parents": [resolved_folder_id],
        "mimeType": mime_type,
    }

    if base64_content is not None:
        file_metadata["mimeType"] = content_mime_type
        media = MediaIoBaseUpload(
            io.BytesIO(file_data),
            mimetype=content_mime_type,
            resumable=_use_resumable_upload(len(file_data)),
            chunksize=UPLOAD_CHUNK_SIZE_BYTES,
        )

        created_file = await asyncio.to_thread(
```
*… cut: 204 more lines (see link)*

**`import_to_google_doc`** — [gdrive/drive_tools.py:1421-1497](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/gdrive/drive_tools.py#L1421-L1497) — used by: `import_to_google_doc`

```python
@server.tool(
    title="Import to Google Doc",
    annotations=ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=True,
    ),
)
@handle_http_errors("import_to_google_doc", service_type="drive")
@require_google_service("drive", "drive_file")
async def import_to_google_doc(
    service,
    user_google_email: str,
    file_name: str,
    content: Optional[str] = None,
    file_path: Optional[str] = None,
    file_url: Optional[str] = None,
    source_format: Optional[str] = None,
    folder_id: str = "root",
    base64_content: Optional[str] = None,
    base64_sha256: Optional[str] = None,
) -> str:
    """
    Imports a file (Markdown, DOCX, TXT, HTML, RTF, ODT) into Google Docs format with automatic conversion.

    Google Drive automatically converts the source file to native Google Docs format,
    preserving formatting like headings, lists, bold, italic, etc.
    Binary sources may be passed directly as base64_content. For batch operations,
    prefer file_path for files on disk so callers do not need
    to load full file contents into their context.

    Args:
        user_google_email (str): The user's Google email address. Required.
        file_name (str): The name for the new Google Doc (extension will be ignored).
        content (Optional[str]): Text content for text-based formats. Use only for short snippets or content already in memory.
        file_path (Optional[str]): Local file path or file:// URL for any supported format (MD, TXT, HTML, DOCX, ODT, RTF). Appropriate for larger files than content, but file_path may still load the file into memory or perform non-streaming reads. Avoid very large files that could exceed memory or time limits; use streaming/chunked uploads or an alternative API for huge files.
        file_url (Optional[str]): Remote URL to fetch the file from (http/https).
        source_format (Optional[str]): Source format hint ('md', 'markdown', 'docx', 'txt', 'html', 'rtf', 'odt').
                                       Auto-detected from file_name extension if not provided.
        folder_id (str): The ID of the parent folder. Defaults to 'root'.
        base64_content (Optional[str]): Standard base64-encoded bytes for a binary source such as DOCX or ODT.
        base64_sha256 (Optional[str]): Expected SHA-256 of decoded base64_content. Recommended for binary payload integrity checks.

    Returns:
        str: Confirmation message with the new Google Doc link.

    Examples:
        # Import a markdown file from disk (preferred for batch operations)
        import_to_google_doc(file_name="My Doc.md", file_path="/path/to/my-doc.md", source_format="md")

        # Import markdown content directly
        import_to_google_doc(file_name="My Doc.md", content="# Title\\n\\nHello **world**")

        # Import a local DOCX file
        import_to_google_doc(file_name="Report", file_path="/path/to/report.docx")

        # Import from URL
        import_to_google_doc(file_name="Remote Doc", file_url="https://example.com/doc.md")
    """
    return await _import_with_conversion(
        service,
        tool_name="import_to_google_doc",
        target_label="Google Doc",
        id_label="Document ID",
        target_mime_type=GOOGLE_DOCS_MIME_TYPE,
        format_map=GOOGLE_DOCS_IMPORT_FORMATS,
        user_google_email=user_google_email,
        file_name=file_name,
        content=content,
        file_path=file_path,
        file_url=file_url,
        source_format=source_format,
        folder_id=folder_id,
        base64_content=base64_content,
        base64_sha256=base64_sha256,
    )
```

**`import_to_google_slides`** — [gdrive/drive_tools.py:1500-1568](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/gdrive/drive_tools.py#L1500-L1568) — used by: `import_to_google_slides`

```python
@server.tool(
    title="Import to Google Slides",
    annotations=ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=True,
    ),
)
@handle_http_errors("import_to_google_slides", service_type="drive")
@require_google_service("drive", "drive_file")
async def import_to_google_slides(
    service,
    user_google_email: str,
    file_name: str,
    file_path: Optional[str] = None,
    file_url: Optional[str] = None,
    source_format: Optional[str] = None,
    folder_id: str = "root",
    base64_content: Optional[str] = None,
    base64_sha256: Optional[str] = None,
) -> str:
    """
    Imports a presentation (PPTX, PPT, ODP) into Google Slides format with automatic conversion.

    Google Drive automatically converts the source presentation to native Google Slides format,
    preserving slides, layouts, text, and images.
    Binary sources may be passed directly as base64_content. For batch operations,
    prefer file_path for files on disk so callers do not need
    to load full file contents into their context.

    Args:
        user_google_email (str): The user's Google email address. Required.
        file_name (str): The name for the new Google Slides presentation (extension will be ignored).
        file_path (Optional[str]): Local file path or file:// URL for any supported format (PPTX, PPT, ODP). Appropriate for larger files than content, but file_path may still load the file into memory or perform non-streaming reads. Avoid very large files that could exceed memory or time limits; use streaming/chunked uploads or an alternative API for huge files.
        file_url (Optional[str]): Remote URL to fetch the presentation from (http/https).
        source_format (Optional[str]): Source format hint ('pptx', 'ppt', 'odp').
                                       Auto-detected from file_name extension if not provided.
        folder_id (str): The ID of the parent folder. Defaults to 'root'.
        base64_content (Optional[str]): Standard base64-encoded bytes for a PPTX or ODP source.
        base64_sha256 (Optional[str]): Expected SHA-256 of decoded base64_content. Recommended for binary payload integrity checks.

    Returns:
        str: Confirmation message with the new Google Slides link.

    Examples:
        # Import a local PowerPoint file (preferred for batch operations)
        import_to_google_slides(file_name="Deck", file_path="/path/to/deck.pptx")

        # Import from URL
        import_to_google_slides(file_name="Remote Deck", file_url="https://example.com/deck.pptx")
    """
    return await _import_with_conversion(
        service,
        tool_name="import_to_google_slides",
        target_label="Google Slides presentation",
        id_label="Presentation ID",
        target_mime_type=GOOGLE_SLIDES_MIME_TYPE,
        format_map=GOOGLE_SLIDES_IMPORT_FORMATS,
        user_google_email=user_google_email,
        file_name=file_name,
        content=None,
        file_path=file_path,
        file_url=file_url,
        source_format=source_format,
        folder_id=folder_id,
        base64_content=base64_content,
        base64_sha256=base64_sha256,
    )
```

**`import_to_google_sheets`** — [gdrive/drive_tools.py:1571-1644](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/gdrive/drive_tools.py#L1571-L1644) — used by: `import_to_google_sheets`

```python
@server.tool(
    title="Import to Google Sheets",
    annotations=ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=True,
    ),
)
@handle_http_errors("import_to_google_sheets", service_type="drive")
@require_google_service("drive", "drive_file")
async def import_to_google_sheets(
    service,
    user_google_email: str,
    file_name: str,
    content: Optional[str] = None,
    file_path: Optional[str] = None,
    file_url: Optional[str] = None,
    source_format: Optional[str] = None,
    folder_id: str = "root",
    base64_content: Optional[str] = None,
    base64_sha256: Optional[str] = None,
) -> str:
    """
    Imports a spreadsheet (XLSX, XLS, ODS, CSV, TSV) into Google Sheets format with automatic conversion.

    Google Drive automatically converts the source spreadsheet to native Google Sheets format,
    preserving rows, columns, sheets, and values.
    Binary sources may be passed directly as base64_content. For batch operations,
    prefer file_path for files on disk so callers do not need
    to load full file contents into their context.

    Args:
        user_google_email (str): The user's Google email address. Required.
        file_name (str): The name for the new Google Sheets spreadsheet (extension will be ignored).
        content (Optional[str]): Text content for text-based formats (CSV, TSV). Use only for short snippets or content already in memory.
        file_path (Optional[str]): Local file path or file:// URL for any supported format (XLSX, XLS, ODS, CSV, TSV). Appropriate for larger files than content, but file_path may still load the file into memory or perform non-streaming reads. Avoid very large files that could exceed memory or time limits; use streaming/chunked uploads or an alternative API for huge files.
        file_url (Optional[str]): Remote URL to fetch the spreadsheet from (http/https).
        source_format (Optional[str]): Source format hint ('xlsx', 'xls', 'ods', 'csv', 'tsv').
                                       Auto-detected from file_name extension if not provided.
        folder_id (str): The ID of the parent folder. Defaults to 'root'.
        base64_content (Optional[str]): Standard base64-encoded bytes for an XLSX, XLS, or ODS source.
        base64_sha256 (Optional[str]): Expected SHA-256 of decoded base64_content. Recommended for binary payload integrity checks.

    Returns:
        str: Confirmation message with the new Google Sheets link.

    Examples:
        # Import a local Excel file (preferred for batch operations)
        import_to_google_sheets(file_name="Budget", file_path="/path/to/budget.xlsx")

        # Import CSV content directly
        import_to_google_sheets(file_name="Data.csv", content="a,b,c\\n1,2,3", source_format="csv")

        # Import from URL
        import_to_google_sheets(file_name="Remote Sheet", file_url="https://example.com/data.xlsx")
    """
    return await _import_with_conversion(
        service,
        tool_name="import_to_google_sheets",
        target_label="Google Sheets spreadsheet",
        id_label="Spreadsheet ID",
        target_mime_type=GOOGLE_SHEETS_MIME_TYPE,
        format_map=GOOGLE_SHEETS_IMPORT_FORMATS,
        user_google_email=user_google_email,
        file_name=file_name,
        content=content,
        file_path=file_path,
        file_url=file_url,
        source_format=source_format,
        folder_id=folder_id,
        base64_content=base64_content,
        base64_sha256=base64_sha256,
    )
```

**`update_drive_file`** — [gdrive/drive_tools.py:1924-2297](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/gdrive/drive_tools.py#L1924-L2297) — used by: `update_drive_file`

```python
@server.tool(
    title="Update Drive File",
    annotations=ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=True,
        idempotentHint=False,
        openWorldHint=True,
    ),
)
@handle_http_errors("update_drive_file", is_read_only=False, service_type="drive")
@require_google_service("drive", "drive_file")
async def update_drive_file(
    service,
    user_google_email: str,
    file_id: str,
    # File metadata updates
    name: Optional[str] = None,
    description: Optional[str] = None,
    mime_type: Optional[str] = None,
    # Folder organization
    add_parents: Optional[str] = None,  # Comma-separated folder IDs to add
    remove_parents: Optional[str] = None,  # Comma-separated folder IDs to remove
    # File status
    starred: Optional[bool] = None,
    trashed: Optional[bool] = None,
    # Sharing and permissions
    writers_can_share: Optional[bool] = None,
    copy_requires_writer_permission: Optional[bool] = None,
    # Custom properties
    properties: Optional[dict] = None,  # User-visible custom properties
    # Content replacement (re-import with format conversion, preserving the file ID)
    content: Optional[str] = None,  # Text content (markdown, TXT, HTML)
    file_path: Optional[str] = None,  # Local file path (DOCX, ODT, etc.)
    file_url: Optional[str] = None,  # Remote URL to fetch content from
    source_format: Optional[str] = None,  # Format hint (md, docx, txt, html, rtf, odt)
    mode: str = "replace",  # replace | append | prepend
) -> str:
    """
    Updates metadata, properties, and/or content of a Google Drive file.

    Providing one of ``content``, ``file_path``, or ``file_url`` replaces the file's
    content in place, preserving the existing file ID, sharing, comments, and links.
    For native Google Docs/Sheets/Slides the source is uploaded with its source MIME
    type so the Drive API applies the same format conversion as import_to_google_doc
    (markdown headings, tables, bold, etc.). For any other file (.md, .txt, .pdf, ...)
    there is nothing to convert, so the bytes are written back as-is under the file's
    own MIME type. Metadata and content can be updated in a single call.

    ``mode='append'``/``'prepend'`` splice ``content`` onto the file's existing text
    server-side, so only the new text has to be supplied — no need to send the whole
    file back to rewrite it.

    Drive shortcuts are handled according to the kind of update: supported
    resource-local metadata changes (rename, move, trash, star, description, and
    custom properties) apply to the supplied shortcut, while content replacement
    follows the shortcut and updates its target. To avoid applying metadata to the
    wrong resource, a shortcut call cannot combine content with resource-local
    metadata. Update the shortcut metadata and target content in separate calls.

    Args:
        user_google_email (str): The user's Google email address. Required.
        file_id (str): The ID of the file to update. Required.
        name (Optional[str]): New name for the file.
        description (Optional[str]): New description for the file.
        mime_type (Optional[str]): New MIME type (note: changing type may require
            content upload). For a shortcut ID, this must accompany content and applies
            to the resolved target.
        add_parents (Optional[str]): Comma-separated folder IDs to add as parents.
        remove_parents (Optional[str]): Comma-separated folder IDs to remove from parents.
        starred (Optional[bool]): Whether to star/unstar the file.
        trashed (Optional[bool]): Whether to move file to/from trash.
        writers_can_share (Optional[bool]): Whether editors can share the file. Pass the
            target ID directly; this cannot be changed on a shortcut resource.
        copy_requires_writer_permission (Optional[bool]): Whether copying requires writer
            permission. Pass the target ID directly; this cannot be changed on a
            shortcut resource.
        properties (Optional[dict]): Custom key-value properties for the file.
        content (Optional[str]): New text content for text-based formats (markdown, TXT, HTML).
        file_path (Optional[str]): Local file path for binary formats (DOCX, ODT). Supports file:// URLs.
        file_url (Optional[str]): Remote http(s) URL to fetch new content from.
        source_format (Optional[str]): Source format hint for conversion
            (md, markdown, docx, txt, html, rtf, odt). Auto-detected when omitted, and
            ignored for non-Google files, which are uploaded without conversion.
            Provide at most one of content/file_path/file_url.
        mode (str): How to apply the new content — 'replace' (default), 'append', or
            'prepend'. Append/prepend require 'content' and a UTF-8 text file such as
            .md or .txt; a newline is inserted at the seam if neither side has one.
            For native Google Docs use insert_doc_elements, modify_doc_text, or
            find_and_replace_doc, which edit in place instead of rewriting the file.

    Returns:
        str: Confirmation message with details of the updates applied.
    """
    logger.info(f"[update_drive_file] Updating file {file_id} for {user_google_email}")

    if mode not in CONTENT_UPDATE_MODES:
        raise ValueError(
            f"Unsupported mode: '{mode}'. Supported: {', '.join(CONTENT_UPDATE_MODES)}."
        )
    if mode != "replace" and mime_type is not None:
        raise ValueError(f"mime_type cannot be set when mode='{mode}'.")
    if mode != "replace" and content is None:
        raise ValueError(
            f"mode='{mode}' requires 'content' (the text to add). "
            "'file_path' and 'file_url' are only supported with mode='replace'."
        )

    replacing_content = any(x is not None for x in (content, file_path, file_url))
    current_file_fields = (
        "name, description, mimeType, parents, starred, trashed, webViewLink, "
        "writersCanShare, copyRequiresWriterPermission, properties"
    )
    supplied_file_id = file_id
    resolved_file_id, current_file = await resolve_drive_item(
        service,
        supplied_file_id,
        extra_fields=current_file_fields,
        # Inspect the supplied resource before deciding whether a content update may
        # safely follow a shortcut. This prevents metadata in a mixed call from being
        # silently applied to the shortcut target.
```
*… cut: 254 more lines (see link)*

**`_read_attachment_bytes`** — [gmail/gmail_tools.py:1013-1020](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/gmail/gmail_tools.py#L1013-L1020) — used by: `draft_gmail_message`, `send_gmail_message`

```python
def _read_attachment_bytes(file_path: Path) -> bytes:
    """Read a local attachment after enforcing the Gmail size limit."""
    size_bytes = file_path.stat().st_size
    if size_bytes > MAX_EMAIL_ATTACHMENT_BYTES:
        raise ValueError(
            f"Attachment exceeds {MAX_EMAIL_ATTACHMENT_BYTES} bytes: {file_path.name}"
        )
    return file_path.read_bytes()
```

**`_prepare_gmail_message`** — [gmail/gmail_tools.py:1205-1431](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/gmail/gmail_tools.py#L1205-L1431) — used by: `draft_gmail_message`, `send_gmail_message`

```python
def _prepare_gmail_message(
    subject: str,
    body: str,
    to: Optional[str] = None,
    cc: Optional[str] = None,
    bcc: Optional[str] = None,
    thread_id: Optional[str] = None,
    in_reply_to: Optional[str] = None,
    references: Optional[str] = None,
    body_format: Literal["plain", "html"] = "plain",
    from_email: Optional[str] = None,
    from_name: Optional[str] = None,
    attachments: Optional[List[Dict[str, str]]] = None,
) -> tuple[str, Optional[str], int, List[str]]:
    """
    Prepare a Gmail message with threading and attachment support.

    Args:
        subject: Email subject
        body: Email body content
        to: Optional recipient email address
        cc: Optional CC email address
        bcc: Optional BCC email address
        thread_id: Optional Gmail thread ID to reply within
        in_reply_to: Optional Message-ID of the message being replied to
        references: Optional chain of Message-IDs for proper threading
        body_format: Content type for the email body ('plain' or 'html')
        from_email: Optional sender email address
        from_name: Optional sender display name (e.g., "Peter Hartree")
        attachments: Optional list of attachments. Each can have 'path' (file path) OR 'content' (base64) + 'filename'

    Returns:
        Tuple of (raw_message, thread_id, attached_count, attachment_errors)
        where raw_message is base64 encoded.
    """
    # Handle reply subject formatting
    reply_subject = subject
    if in_reply_to and not subject.lower().startswith("re:"):
        reply_subject = f"Re: {subject}"

    # Prepare the email
    normalized_format = body_format.lower()
    if normalized_format not in {"plain", "html"}:
        raise ValueError("body_format must be either 'plain' or 'html'.")

    attached_count = 0
    attachment_errors: List[str] = []
    message = EmailMessage(policy=SMTP)

    message["Subject"] = reply_subject

    # Add sender if provided
    if from_email:
        if from_name:
            # Sanitize from_name to prevent header injection
            safe_name = (
                from_name.replace("\r", "").replace("\n", "").replace("\x00", "")
            )
            message["From"] = formataddr((safe_name, from_email))
        else:
            message["From"] = from_email

    # Add recipients if provided
    if to:
        message["To"] = to
    if cc:
        message["Cc"] = cc
    if bcc:
        message["Bcc"] = bcc

    # Add reply headers for threading
    if in_reply_to:
        message["In-Reply-To"] = in_reply_to

    if references:
        message["References"] = references

    if normalized_format == "html":
        # Include a text/plain fallback so reply drafts and recipients don't
        # depend on clients successfully parsing HTML-only bodies. This is what
        # a non-HTML client actually displays, so block boundaries have to
        # survive -- _html_to_text() flattens them and would run paragraphs
        # together ("First paragraph.Second paragraph.").
        plain_body = html_to_text_preserving_breaks(body).strip()
        message.set_content(plain_body)
        message.add_alternative(body, subtype="html")
    else:
        message.set_content(body)

    seen_content_ids: set[str] = set()

    for attachment in attachments or []:
        if attachment.get("error"):
            attachment_errors.append(_format_resolved_attachment_error(attachment))
            continue

        file_path = attachment.get("path")
        filename = attachment.get("filename")
        content_base64 = attachment.get("content")
        resolved_bytes = attachment.get("_resolved_bytes")
        mime_type = attachment.get("mime_type")
        content_id = attachment.get("content_id")

        try:
            if resolved_bytes is not None:
                # Pre-resolved from a URL by _resolve_url_attachments.
                file_data = resolved_bytes
                if not filename:
                    filename = "attachment"
                if not mime_type:
                    mime_type = "application/octet-stream"
            elif file_path:
                path_obj = validate_file_path(file_path)
                if not path_obj.exists():
                    logger.error(f"File not found: path_len={len(file_path)}")
                    continue

                with open(path_obj, "rb") as f:
                    file_data = f.read()
```
*… cut: 107 more lines (see link)*

**`branch`** — [gmail/gmail_tools.py:2426-2524](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/gmail/gmail_tools.py#L2426-L2524) — used by: `send_gmail_message`

```python
async def send_gmail_message(
    service,
    user_google_email: str,
    to: Annotated[
        Optional[str],
        Field(
            description="Recipient email address. Optional when replying with reply_all=True, which derives it from the thread.",
        ),
    ] = None,
    subject: Annotated[
        Optional[str],
        Field(
            description="Email subject. Required when sending; optional when forwarding (defaults to 'Fwd: <original subject>').",
        ),
    ] = None,
    body: Annotated[
        Optional[str],
        Field(
            description="Email body content (plain text or HTML). Required when sending. When forwarding, this is an optional note prepended above the quoted original.",
        ),
    ] = None,
    body_format: Annotated[
        Literal["plain", "html"],
        Field(
            description="Format of the body content (and of the prepended note when forwarding). Use 'plain' for plaintext or 'html' for HTML content.",
        ),
    ] = "plain",
    forward_message_id: Annotated[
        Optional[str],
        Field(
            description="Set to a Gmail message ID to forward that message instead of composing a new one. The original subject, body, and (optionally) attachments are carried over; 'body' becomes an optional note prepended to the forward.",
        ),
    ] = None,
    include_forwarded_attachments: Annotated[
        bool,
        Field(
            description="When forwarding, whether to include the original message's attachments. Ignored unless forward_message_id is set.",
        ),
    ] = True,
    cc: Annotated[
        Optional[str], Field(description="Optional CC email address.")
    ] = None,
    bcc: Annotated[
        Optional[str], Field(description="Optional BCC email address.")
    ] = None,
    from_name: Annotated[
        Optional[str],
        Field(
            description="Optional sender display name (e.g., 'Peter Hartree'). If provided, the From header will be formatted as 'Name <email>'.",
        ),
    ] = None,
    from_email: Annotated[
        Optional[str],
        Field(
            description="Optional 'Send As' alias email address. Must be configured in Gmail settings (Settings > Accounts > Send mail as). If not provided, uses the authenticated user's email.",
        ),
    ] = None,
    thread_id: Annotated[
        Optional[str],
        Field(
            description="Optional Gmail thread ID to reply within. When in_reply_to is omitted, replies to the latest non-draft, non-trash message with an RFC Message-ID.",
        ),
    ] = None,
    in_reply_to: Annotated[
        Optional[str],
        Field(
            description="Optional RFC Message-ID to explicitly reply to a specific message (e.g., '<message123@gmail.com>'). Omit to reply to the latest eligible message in thread_id.",
        ),
    ] = None,
    references: Annotated[
        Optional[str],
        Field(
            description="Optional Message-ID ancestry chain. Normally omit when thread_id is provided; the server derives the chain through the selected reply target.",
        ),
    ] = None,
    attachments: Annotated[
        Optional[DictList],
        Field(
            description='Optional list of attachments. Each can have: "url" (fetch from URL — works with MCP attachment URLs from get_drive_file_download_url / get_gmail_attachment_content), OR "path" (file path, auto-encodes), OR "content" (standard base64, not urlsafe) + "filename". Optional "mime_type". Optional "content_id" (string) makes the attachment inline-rendered: it lands in a multipart/related part with `Content-ID: <content_id>` and `Content-Disposition: inline`, and the HTML body can reference it via `<img src="cid:<content_id>">` (RFC 2392). Without `content_id` the attachment is a regular multipart/mixed attachment. Example: [{"url": "https://host/attachments/abc-123", "filename": "report.pdf"}]',
        ),
    ] = None,
    include_signature: Annotated[
        bool,
        Field(
            description="Whether to append the Gmail signature from Settings > Signature when available. Defaults to true.",
        ),
    ] = True,
    quote_original: Annotated[
        bool,
        Field(
            description="Whether to include the message being replied to as a quoted original. Only has an effect when thread_id is provided. Defaults to false.",
        ),
    ] = False,
    reply_all: Annotated[
        bool,
        Field(
            description="Whether to derive reply-all recipients from the thread: To = the sender being replied to, Cc = the other participants, excluding the authenticated account and from_email. Requires thread_id. Explicit to/cc win; when cc is omitted the sender being replied to is added to the derived Cc if they are not already in To. Defaults to false.",
        ),
    ] = False,
```

**`draft_gmail_message`** — [gmail/gmail_tools.py:2980-3271](https://github.com/taylorwilsdon/google_workspace_mcp/blob/54b1c56f7f9912ce32681460d7ca38f9c2a37564/gmail/gmail_tools.py#L2980-L3271) — used by: `draft_gmail_message`

```python
@server.tool(
    title="Draft Gmail Message",
    annotations=ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=True,
    ),
)
@handle_http_errors("draft_gmail_message", service_type="gmail")
@require_google_service("gmail", GMAIL_COMPOSE_SCOPE)
async def draft_gmail_message(
    service,
    user_google_email: str,
    subject: Annotated[str, Field(description="Email subject.")],
    body: Annotated[str, Field(description="Email body (plain text).")],
    body_format: Annotated[
        Literal["plain", "html"],
        Field(
            description="Email body format. Use 'plain' for plaintext or 'html' for HTML content.",
        ),
    ] = "plain",
    to: Annotated[
        Optional[str],
        Field(
            description="Optional recipient email address.",
        ),
    ] = None,
    cc: Annotated[
        Optional[str], Field(description="Optional CC email address.")
    ] = None,
    bcc: Annotated[
        Optional[str], Field(description="Optional BCC email address.")
    ] = None,
    from_name: Annotated[
        Optional[str],
        Field(
            description="Optional sender display name (e.g., 'Peter Hartree'). If provided, the From header will be formatted as 'Name <email>'.",
        ),
    ] = None,
    from_email: Annotated[
        Optional[str],
        Field(
            description="Optional 'Send As' alias email address. Must be configured in Gmail settings (Settings > Accounts > Send mail as). If not provided, uses the account's default Send As address, falling back to the authenticated user's email when Gmail returns no usable Send-As entry or settings access is not authorized.",
        ),
    ] = None,
    thread_id: Annotated[
        Optional[str],
        Field(
            description="Optional Gmail thread ID to reply within. When in_reply_to is omitted, replies to the latest non-draft, non-trash message with an RFC Message-ID.",
        ),
    ] = None,
    in_reply_to: Annotated[
        Optional[str],
        Field(
            description="Optional RFC Message-ID to explicitly reply to a specific message (e.g., '<message123@gmail.com>'). Omit to reply to the latest eligible message in thread_id.",
        ),
    ] = None,
    references: Annotated[
        Optional[str],
        Field(
            description="Optional Message-ID ancestry chain. Normally omit when thread_id is provided; the server derives the chain through the selected reply target.",
        ),
    ] = None,
    attachments: Annotated[
        Optional[DictList],
        Field(
            description="Optional list of attachments. Each can have: 'url' (fetch from URL — works with MCP attachment URLs from get_drive_file_download_url / get_gmail_attachment_content), OR 'path' (file path, auto-encodes), OR 'content' (standard base64, not urlsafe) + 'filename'. Optional 'mime_type'. Optional 'content_id' (string) makes the attachment inline-rendered: it lands in a multipart/related part with `Content-ID: <content_id>` and `Content-Disposition: inline`, and the HTML body can reference it via `<img src=\"cid:<content_id>\">` (RFC 2392). Without `content_id` the attachment is a regular multipart/mixed attachment.",
        ),
    ] = None,
    include_signature: Annotated[
        bool,
        Field(
            description="Whether to append the Gmail signature from Settings > Signature when available. Defaults to true.",
        ),
    ] = True,
    quote_original: Annotated[
        bool,
        Field(
            description="Whether to include the original message as a quoted reply. Only has an effect when thread_id is provided. Defaults to false.",
        ),
    ] = False,
) -> str:
    """
    Creates a draft email in the user's Gmail account. Supports both new drafts and reply drafts with optional attachments.
    Supports Gmail's "Send As" feature to draft from configured alias addresses.

    SCHEDULED SEND IS NOT AVAILABLE. Gmail's REST API exposes no send-time
    parameter; the Schedule send feature is web-UI only, and a message cannot be
    placed in the Scheduled folder through the API. Do not claim a message was
    scheduled. To deliver at a chosen time, create a draft with
    draft_gmail_message. An external scheduler must retain the message data to
    create and send a new message via send_gmail_message then, or call
    users.drafts.send with the draft ID returned by draft_gmail_message.
    Alternatively, let the user schedule the draft in the Gmail UI.

    Args:
        user_google_email (str): The user's Google email address. Required for authentication.
        subject (str): Email subject.
        body (str): Email body (plain text).
        body_format (Literal['plain', 'html']): Email body format. Defaults to 'plain'.
        to (Optional[str]): Optional recipient email address. Can be left empty for drafts.
        cc (Optional[str]): Optional CC email address.
        bcc (Optional[str]): Optional BCC email address.
        from_name (Optional[str]): Optional sender display name. If provided, the From header will be formatted as 'Name <email>'.
        from_email (Optional[str]): Optional 'Send As' alias email address. The alias must be
            configured in Gmail settings (Settings > Accounts > Send mail as). If not provided,
            the draft uses the account's default Send As address, then the primary or first
            usable Send-As entry, falling back to the authenticated user's email when Gmail
            returns no usable entry or settings access is not authorized.
        thread_id (Optional[str]): Optional Gmail thread ID to reply within. When
            in_reply_to is omitted, replies to the latest non-draft, non-trash message
            with an RFC Message-ID.
        in_reply_to (Optional[str]): Optional RFC Message-ID to explicitly reply to
            a specific message. Omit to reply to the latest eligible message.
        references (Optional[str]): Optional RFC Message-ID ancestry chain. Normally
            omit when thread_id is provided; the chain is derived automatically.
        attachments (List[Dict[str, str]]): Optional list of attachments. Each dict can contain:
            Option 1 - File path (auto-encodes):
              - 'path' (required): File path to attach
```
*… cut: 172 more lines (see link)*

### yzfly/mcp-python-interpreter

- Repository: https://github.com/yzfly/mcp-python-interpreter  
- Tested commit: [`84ac42d33a6e`](https://github.com/yzfly/mcp-python-interpreter/tree/84ac42d33a6ef80d768c100d033fe9b118c4787c)  
- License: MIT  
- Tools: `install_package`, `run_python_file`

**`run_subprocess_async`** — [mcp_python_interpreter/server.py:197-256](https://github.com/yzfly/mcp-python-interpreter/blob/84ac42d33a6ef80d768c100d033fe9b118c4787c/mcp_python_interpreter/server.py#L197-L256) — used by: `install_package`, `run_python_file`

```python
async def run_subprocess_async(
    cmd: List[str],
    cwd: Optional[str] = None,
    timeout: int = 300,
    input_data: Optional[str] = None
) -> Dict[str, Any]:
    """Run subprocess with Windows compatibility."""
    
    # On Windows, use thread pool for reliability
    if sys.platform == "win32":
        if input_data:
            print("Warning: input_data not supported on Windows sync mode", file=sys.stderr)
        
        loop = asyncio.get_event_loop()
        from functools import partial
        func = partial(_run_subprocess_sync, cmd, cwd, timeout)
        result = await loop.run_in_executor(_executor, func)
        return result
    
    # On Unix, use asyncio
    try:
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            stdin=asyncio.subprocess.PIPE if input_data else asyncio.subprocess.DEVNULL,
            cwd=cwd
        )
        
        try:
            stdout, stderr = await asyncio.wait_for(
                process.communicate(input=input_data.encode('utf-8') if input_data else None),
                timeout=timeout
            )
            
            return {
                "stdout": stdout.decode('utf-8', errors='replace'),
                "stderr": stderr.decode('utf-8', errors='replace'),
                "status": process.returncode
            }
            
        except asyncio.TimeoutError:
            try:
                process.kill()
                await process.wait()
            except:
                pass
            
            return {
                "stdout": "",
                "stderr": f"Execution timed out after {timeout} seconds",
                "status": -1
            }
            
    except Exception as e:
        return {
            "stdout": "",
            "stderr": f"Error executing command: {str(e)}",
            "status": -1
        }
```

**`get_python_environments`** — [mcp_python_interpreter/server.py:308-376](https://github.com/yzfly/mcp-python-interpreter/blob/84ac42d33a6ef80d768c100d033fe9b118c4787c/mcp_python_interpreter/server.py#L308-L376) — used by: `install_package`, `run_python_file`

```python
def get_python_environments() -> List[Dict[str, str]]:
    """Get all available Python environments."""
    environments = []
    
    if DEFAULT_PYTHON_PATH != sys.executable:
        try:
            result = subprocess.run(
                [DEFAULT_PYTHON_PATH, "-c", "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')"],
                capture_output=True, text=True, check=True, timeout=10,
                stdin=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
            )
            version = result.stdout.strip()
            
            environments.append({
                "name": "default",
                "path": DEFAULT_PYTHON_PATH,
                "version": version
            })
        except Exception as e:
            print(f"Error getting version for custom Python path: {e}", file=sys.stderr)
    
    environments.append({
        "name": "system",
        "path": sys.executable,
        "version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    })
    
    # Try conda environments
    try:
        result = subprocess.run(
            ["conda", "info", "--envs", "--json"],
            capture_output=True, text=True, check=False, timeout=10,
            stdin=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        )
        
        if result.returncode == 0:
            conda_info = json.loads(result.stdout)
            for env in conda_info.get("envs", []):
                env_name = os.path.basename(env)
                if env_name == "base":
                    env_name = "conda-base"
                
                python_path = os.path.join(env, "bin", "python")
                if not os.path.exists(python_path):
                    python_path = os.path.join(env, "python.exe")
                
                if os.path.exists(python_path):
                    try:
                        version_result = subprocess.run(
                            [python_path, "-c", "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')"],
                            capture_output=True, text=True, check=True, timeout=10,
                            stdin=subprocess.DEVNULL,
                            creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
                        )
                        version = version_result.stdout.strip()
                        
                        environments.append({
                            "name": env_name,
                            "path": python_path,
                            "version": version
                        })
                    except Exception:
                        pass
    except Exception as e:
        print(f"Error getting conda environments: {e}", file=sys.stderr)
    
    return environments
```

**`run_python_file`** — [mcp_python_interpreter/server.py:627-680](https://github.com/yzfly/mcp-python-interpreter/blob/84ac42d33a6ef80d768c100d033fe9b118c4787c/mcp_python_interpreter/server.py#L627-L680) — used by: `run_python_file`

```python
@mcp.tool()
async def run_python_file(
    file_path: str,
    environment: str = "default",
    arguments: Optional[List[str]] = None,
    timeout: int = 300
) -> str:
    """
    Execute a Python file (always uses subprocess for file execution).
    
    Args:
        file_path: Path to the Python file to execute
        environment: Name of the Python environment to use
        arguments: List of command-line arguments to pass to the script
        timeout: Maximum execution time in seconds (default: 300)
    """
    path = Path(file_path)
    if not path.is_absolute():
        path = WORKING_DIR / path
    if not is_path_allowed(path):
        return f"Access denied: Can only run files in working directory: {WORKING_DIR}"

    if not path.exists():
        return f"File '{path}' not found."
    
    environments = get_python_environments()
    
    if environment == "default" and not any(e["name"] == "default" for e in environments):
        environment = "system"
        
    env = next((e for e in environments if e["name"] == environment), None)
    if not env:
        return f"Environment '{environment}' not found. Available: {', '.join(e['name'] for e in environments)}"
    
    cmd = [env["path"], str(path)]
    if arguments:
        cmd.extend(arguments)
    
    result = await run_subprocess_async(cmd, cwd=str(WORKING_DIR), timeout=timeout)
    
    output = f"Execution of '{path}' in '{environment}' environment:\n\n"
    
    if result["status"] == 0:
        output += "--- Output ---\n"
        output += result["stdout"] if result["stdout"] else "(No output)\n"
    else:
        output += f"--- Error (status code: {result['status']}) ---\n"
        output += result["stderr"] if result["stderr"] else "(No error message)\n"
        
        if result["stdout"]:
            output += "\n--- Output ---\n"
            output += result["stdout"]
    
    return output
```

**`install_package`** — [mcp_python_interpreter/server.py:683-718](https://github.com/yzfly/mcp-python-interpreter/blob/84ac42d33a6ef80d768c100d033fe9b118c4787c/mcp_python_interpreter/server.py#L683-L718) — used by: `install_package`

```python
@mcp.tool()
async def install_package(
    package_name: str,
    environment: str = "default",
    upgrade: bool = False,
    timeout: int = 300
) -> str:
    """
    Install a Python package in the specified environment.
    
    Args:
        package_name: Name of the package to install
        environment: Name of the Python environment
        upgrade: Whether to upgrade if already installed
        timeout: Maximum execution time in seconds
    """
    environments = get_python_environments()
    
    if environment == "default" and not any(e["name"] == "default" for e in environments):
        environment = "system"
        
    env = next((e for e in environments if e["name"] == environment), None)
    if not env:
        return f"Environment '{environment}' not found. Available: {', '.join(e['name'] for e in environments)}"
    
    cmd = [env["path"], "-m", "pip", "install"]
    if upgrade:
        cmd.append("--upgrade")
    cmd.append(package_name)
    
    result = await run_subprocess_async(cmd, timeout=timeout)
    
    if result["status"] == 0:
        return f"Successfully {'upgraded' if upgrade else 'installed'} {package_name} in {environment}."
    else:
        return f"Error installing {package_name}:\n{result['stderr']}"
```

