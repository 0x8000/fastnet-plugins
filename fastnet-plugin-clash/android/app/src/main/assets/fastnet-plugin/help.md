# Clash

The Clash connector runs a pure-Rust Clash/Mihomo-compatible rule engine
(`meow-rs`) in an isolated plugin process so you can route FastNet exit traffic
through Clash subscriptions or local YAML configurations.

## Importing a configuration

1. Make sure the Clash plugin is approved under **Security & Permissions** and
   enabled at the top of the page.
2. Provide your configuration in one of three ways:
   - Paste an `https://` subscription URL and select **Import**.
   - Paste raw Clash YAML directly into the input box and select **Import**.
   - Select the file icon inside the input box to load a local `.yaml`, `.yml`,
     `.json`, `.conf`, or `.txt` file (maximum 2 MiB).

## Choosing an Exit Node

Once imported, open **VPN -> Exit Node** and expand **Clash**:

| Entry type                | Behavior                                                          |
| ------------------------- | ----------------------------------------------------------------- |
| `Automatic (Clash Rules)` | Evaluates your Clash routing rules and proxy groups automatically |
| `Proxy Groups`            | Routes exit traffic through a specific group such as `PROXY`      |
| Individual proxies        | Pins exit traffic directly to one outbound proxy server           |

## Security and Permissions

Clash runs as an external signed plugin bundle (desktop `.fnplugin`) or companion APK
(Android).

- Review the publisher fingerprint and requested permissions before selecting
  **Allow**.
- You can revoke permissions at any time under **Security & Permissions**, or
  uninstall a desktop plugin bundle completely.

## Troubleshooting

### Configuration file rejected

Check that the file is UTF-8 text under 2 MiB and contains valid Clash proxies
or proxy groups.

### Subscription update failed

Verify that the subscription URL is reachable from your current network and
returns a valid Clash configuration payload.
