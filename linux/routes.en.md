# Transfer rules between Mac and Linux

[Русский](routes.md)

Version 1 of `flow-routes` preserves rule order, conditions and actions. Domains and IP networks appear in plain text in the JSON file. Before sharing it, check whether you can disclose those addresses. Placeholders such as `app-1` and `server-1` replace app paths and server IDs. The file excludes subscriptions, passwords, keys, history and quotas.

1. Open the rule editor on the source computer. On Mac, choose **Transfer rules** → **Export draft to JSON…**. On Linux, open **Rules** → **Export…**. Choose a new filename.
2. On the other computer, open the same editor and select the option to import rules. Review direct connections, rule order and the default route. **Domain and subdomains** includes the domain itself.
3. Assign a local app or server to each corresponding placeholder. On Linux, enter the absolute path to an ELF executable without symbolic links. On Mac, select an app with its helpers or a specific process. The scope may differ. Two servers with the same label may refer to different hosts.
4. Click **Replace draft**. This replaces any unsaved edits in the editor. You can undo the change before saving. Check the preview for the base domain, a subdomain and a different app.
5. Save the rules. On Linux, disconnect the session before saving. Reconnect and test a new connection in the target app. Existing connections may continue to use their previous routes.

Limits: 256 rules and 256 KiB. Before transferring rules to Mac, select the proxy as the default route. Review Linux rules that use a launch group or specify only a port and protocol. Version 1 excludes disabled Mac rules, linked addresses, selected tunnel IP networks and tunnel exclusions. The transfer menu is available in Mac builds that include the `flow-policy` library.

## Transfer rules with the Linux CLI

From the project root, check the format using the [shared example](../contracts/policy/portable-v1.json). The `inspect` command reads the input without applying rules:

```bash
umask 077
flowctl routes inspect < contracts/policy/portable-v1.json > assignments.json
```

For your own rules, run `flowctl routes export > Flow-rules.json` and pass the file to `inspect`. The CLI exports the saved version. Choose new filenames because shell redirection overwrites existing files.

In `assignments.json`, fill in `bindings[].value`. For `app-1`, specify a local executable. For `server-1`, copy the exact `id` from the `profiles` array in `flowctl status --json`. If you see `group-1`, enter the launch group name. The assignments file contains local paths and IDs. Keep it on this computer.

Review the output of `flowctl routes resolve < assignments.json`. To replace the rules, use the `revision` number from the snapshot you reviewed. For example, if the revision is 42:

```bash
flowctl routes replace 42 --confirm < assignments.json
```

This replaces all rules for the current list. With `temporary_policy: true`, changes apply only to the temporary import. If the service returns `stale_revision`, review the assignments and active rules again. If the version differs, the file cannot be read, an app is missing or a binding is unknown, correct the problem and repeat the import.
