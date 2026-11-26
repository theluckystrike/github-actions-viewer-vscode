# GitHub Actions Workflow Viewer for VS Code

Inspect `.github/workflows/*.yml`, `.github/workflows/*.yaml` and `*.workflow.yml` files right in VS Code without signing in to GitHub or making API calls. Production CI workflows grow across chained `needs:` jobs, cron schedules, `pull_request_target` triggers, third-party actions and secret references where an unpinned `@main` action, a `permissions: write-all` grant, a script-injection expression or a hardcoded secret is easy to miss. This extension parses workflow YAML locally in plain JavaScript with zero GitHub authentication and zero cloud calls.

![GitHub Actions Workflow Viewer showing job dependency DAG, trigger matrix, action SHA pinning and security findings](images/screenshot.png)

## What it opens

- `.github/workflows/*.yml`, `.github/workflows/*.yaml` and `*.workflow.yml` files.
- Any open workflow YAML file via the Command Palette or Explorer context menu (Open in GitHub Actions Workflow Viewer).
- Nothing to install, no GitHub login or personal access token required, nothing uploaded.

## The free part

- Job dependency DAG: lists every job with its runner, `needs:` dependencies, computed execution tier, matrix flag and step count.
- Action SHA-pinning table: audits every `uses:` reference across jobs and steps, distinguishing full 40-character commit SHAs from mutable tags (`@v4`) and branches (`@main`).
- Trigger and secrets summary: displays `on:` events (`push`, `pull_request`, `pull_request_target`, `schedule` crons) alongside every `${{ secrets.* }}` reference and line number.
- Static security findings: flags unpinned `@main`/`@v4` actions, `permissions: write-all`, `pull_request_target` PR head checkout, untrusted `${{ github.event.* }}` script injection in `run:` blocks, plaintext secrets and missing `timeout-minutes:`.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown SHA-pinning and permissions security audit for one workflow or a `.github/workflows` folder, compare two workflow YAML files side by side in Markdown to spot job or security drift, or export a Mermaid job DAG, Markdown report and CSV job and action inventory locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Reading a 400-line workflow file as raw YAML makes it easy to miss that one job still pulls `actions/checkout@main`, that `permissions: write-all` sits at the top of the file, or that an untrusted pull request title is interpolated inside a shell `run:` step. A local viewer puts the job DAG, action pinning status and findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-github-actions-viewer/](https://vscode.zovo.one/extensions/zovo-github-actions-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
