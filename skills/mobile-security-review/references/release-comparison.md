# Compare Android releases

Choose merged, decoded XML from two builds of the same application. Record both artifact identifiers and variants. Supply the resolved network file for each manifest that declares one.

```sh
python3 <skill-dir>/scripts/compare_android.py \
  --before-manifest previous/AndroidManifest.xml \
  --after-manifest current/AndroidManifest.xml \
  --before-network-config previous/network_security_config.xml \
  --after-network-config current/network_security_config.xml
```

Omit a network argument when that release has no network configuration. Supplied resources are caller-selected and their linkage requires review.

The JSON report gives each change's category and before/after values. The comparison covers selected application flags, permission requests/definitions, SDK declarations, and named activities, aliases, services, receivers, and providers. Component records include export, permission, enabled, URI-grant, authority, and alias-target attributes plus child declarations such as intent filters. Network changes include the structured XML before and after, including debug overrides.

Class names are normalized using the manifest package. XML formatting, attribute order, and child order are ignored, while duplicate child declarations are preserved. Missing selected attributes appear as null. Network comparisons preserve declared nesting and values and require contextual review to establish effective behavior.

Exit 0 means the selected declarations match. Exit 1 means changes require review, including removals and restrictive changes. Exit 2 means inputs were incomplete or invalid, or the package names differed. Incomplete input suppresses the comparison to avoid misleading removals.

Inspect changes for intended behavior. For example, review a component moving from exported=false to exported=true against its callers, input handling, and permissions. Evaluate new permission requests against product requirements. Run the XML checker for observations about the current build and use runtime evidence where appropriate.

This comparison reads existing local artifacts. Build selection, resource resolution, omitted platform defaults, code changes, and security impact require separate review. Use current [Android manifest documentation](https://developer.android.com/guide/topics/manifest/manifest-intro) when interpreting declarations. Artifact paths and declarations may contain internal identifiers, so review reports before sharing.
