<!-- LOVABLE:BEGIN -->
> [!IMPORTANT]
> This project is connected to [Lovable](https://lovable.dev). Avoid rewriting
> published git history — force pushing, or rebasing/amending/squashing commits
> that are already pushed — as it rewrites history on Lovable's side and the
> user will likely lose their project history.
>
> Commits you push to the connected branch sync back to Lovable and show up in
> the editor, so keep the branch in a working state.
<!-- LOVABLE:END -->
- Scanner engine lives in src/lib/scanner.server.ts and is called only via scanTarget in scanner.functions.ts, which returns a JSON string — free-form evidence objects are not type-serializable by server functions.

- Keep scanTarget as the only RPC entry and scanner.server.ts as its stable facade; compose server-only engines under sentinel so transport and future browser adapters remain decoupled.
- Route every scanner request through the bounded, scoped HttpEngine; external references are inventory-only and validation fails closed when baseline or evidence validators are disabled.
- Bind the injected HttpEngine fetch transport to globalThis before DNS or target calls; Workers requires the native fetch receiver rather than an engine instance.
- Use semantic validators and module status accounting, not response codes or alert totals, for confidence and coverage; HTTP fixtures must exercise regression rules before changes ship.
- Browser adapters are injected interfaces, and test-account descriptors contain references only; no provider or credential storage is assumed by HTTP discovery.
- Keep privacy evidence value-free and sanitize both server reports and TXT exports; contextual classifiers inspect one bounded record per array and ephemeral HMAC identifiers prevent dictionary recovery of low-entropy values.
- Derive the owner-facing exposure panel only from existing report evidence in a browser-safe projection; external and database references must never imply verified access or trigger new requests.
