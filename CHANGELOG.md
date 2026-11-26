# Changelog

## 0.1.0

- First release: `.github/workflows/*.yml`, `.github/workflows/*.yaml` and `*.workflow.yml` in a read-only offline workflow viewer, parsed locally with plain JavaScript and zero GitHub auth or cloud calls.
- Job dependency DAG (`needs:` tiers), trigger matrix (`on:` events and schedules), action version and SHA-pinning security table, and static findings (unpinned `@main`/`@v4` actions, `permissions: write-all`, `pull_request_target` checkout, script injection and plaintext secrets).
- Zovo Pro tools with 1 free try each: Markdown SHA-pinning and permissions security audit, two-workflow Markdown diff, and Mermaid DAG plus Markdown and CSV job and action inventory export. Get Zovo Pro first shows what Pro includes and the tries left, in an editor tab.
