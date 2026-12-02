<p align="center">
    <img width="640px" src="https://wazuh.com/brand-assets/Wazuh-Logo.svg"/>
</p>

[![Chat](https://img.shields.io/badge/chat-on%20forums-blue)](https://groups.google.com/forum/#!forum/wazuh)
[![Slack](https://img.shields.io/badge/slack-join-blue.svg)](https://wazuh.com/community/join-us-on-slack)
[![Documentation](https://img.shields.io/badge/documentation-reference-blue)](https://documentation.wazuh.com)

- [Wazuh Indexer Security](#wazuh-indexer-security)
- [Project Resources](#project-resources)
- [Contributing](#contributing)
- [Security](#security)
- [License](#license)
- [Copyright](#copyright)

## Wazuh Indexer Security

The **Wazuh Indexer Security** plugin provides encryption, authentication and authorization for the Wazuh Indexer:
TLS on the HTTP and transport layers, an internal user database plus LDAP, Kerberos, JWT, OpenID Connect, SAML and
proxy authentication, role-based access control at cluster, index, document and field level, audit and compliance
logging, and multi-tenancy for the Wazuh Dashboard.

This repository is an open-source fork of the [OpenSearch security](https://github.com/opensearch-project/security)
plugin, adapted to ensure seamless integration within the Wazuh ecosystem. The plugin is installed as
`wazuh-indexer-security`: its tools live under `plugins/wazuh-indexer-security/tools/` and it reads its configuration
from `wazuh-indexer-security/` under the node's configuration directory (`/etc/wazuh-indexer/wazuh-indexer-security/` on
a package install), not from the upstream `opensearch-security/`.

### Key Components

The **Wazuh Indexer Security** plugin is composed of the following modules:

1. **Security Plugin** (`src/`): The plugin itself.
   - **Authentication backends**: internal users, LDAP / Active Directory, Kerberos, JWT, OpenID Connect, SAML, proxy
     and client certificate authentication.
   - **Authorization**: roles, role mappings, action groups and tenants, with document- and field-level security.
   - **Transport and HTTP encryption**: TLS configuration, certificate validation and hot reloading.
   - **Audit logging**: configurable audit and compliance logging of the requests the cluster serves.
   - **REST management API**: endpoints under `/_plugins/_security` to manage the security configuration at runtime.
   - **Resource sharing**: access control for the resources other plugins declare.

2. **SPI (Service Provider Interface)** (`spi/`): Extensibility mechanism for other plugins.
   - Lets a plugin declare its resources so that the Security plugin enforces access to them.

3. **Sample resource plugin** (`sample-resource-plugin/`): A reference plugin that uses the SPI, used by the
   integration tests.

4. **Backwards compatibility tests** (`bwc-test/`): Rolling and full restart upgrade tests between plugin versions.

5. **OpenSAML library** (`libs/opensaml/`): The SAML dependencies bundled for the SAML authentication backend.

6. **Tools** (`tools/`): The `securityadmin.sh` configuration loader, the password `hash.sh` helper and the
   audit configuration migrater, shipped inside the plugin.

## Project Resources

* [Project Website](https://wazuh.com)
* [Documentation](https://documentation.wazuh.com)
* Need help? Try [Slack](https://wazuh.com/community/join-us-on-slack)

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md) and join in. We welcome bug reports and feature requests through GitHub issues.

## Code of Conduct

This project has adopted the [Amazon Open Source Code of Conduct](CODE_OF_CONDUCT.md).

## Security

To report a possible vulnerability or security issue, please email us at **security@wazuh.com** or open a report under the Security tab. **PLEASE DO NOT OPEN A PUBLIC ISSUE.**

## License

This project is licensed under the [Apache v2.0 License](LICENSE.txt).

## Copyright

Copyright Wazuh, Inc. (Original code Copyright OpenSearch Contributors). See [NOTICE](NOTICE.txt) for details.
