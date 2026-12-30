# Changelog

## [0.4.0](https://github.com/toolworksdev/headvpn/compare/v0.3.0...v0.4.0) (2026-12-30)


### Features

* **kibana:** ✨ reuse the session between runs instead of a login each time ([527a0f9](https://github.com/toolworksdev/headvpn/commit/527a0f99e7e65b40cb398035d12c45a45aa1a822))

## [0.3.0](https://github.com/toolworksdev/headvpn/compare/v0.2.1...v0.3.0) (2026-12-20)


### Features

* ✨ bypass option to keep chosen IPv4 networks off a full-tunnel aws-openvpn session ([b840b61](https://github.com/toolworksdev/headvpn/commit/b840b61d6b5bfbdf368fa02835f3a1798d088105))


### Bug Fixes

* 🐛 answer the AWS WAF challenge in front of the IdP with a headless browser ([1468bb9](https://github.com/toolworksdev/headvpn/commit/1468bb919400492fe450084fa77a8863f5973ecd))
* 🐛 answer the AWS WAF challenge on the Linux aws-openvpn backend ([4e30ea4](https://github.com/toolworksdev/headvpn/commit/4e30ea444995cff06e0f672dfcf789e1ec883c04))
* 🐛 keycloak: drop the query from transport errors ([5bd312a](https://github.com/toolworksdev/headvpn/commit/5bd312a357e319af4b6d003038854a1c0bde0d4b))

## [0.2.1](https://github.com/toolworksdev/headvpn/compare/v0.2.0...v0.2.1) (2026-11-05)


### Bug Fixes

* 🐛 headvpn sso: follow the sign-in service flow of aws sso login ([487ea50](https://github.com/toolworksdev/headvpn/commit/487ea50edbdd5679fa0c119e6153fc5343610b2a))

## [0.2.0](https://github.com/toolworksdev/headvpn/compare/v0.1.0...v0.2.0) (2026-11-04)


### Features

* ✨ headvpn sso: answer the browser half of aws sso login ([5f5a628](https://github.com/toolworksdev/headvpn/commit/5f5a628d63a6a220233d4fce3ea2be6d13325e71))
* **kibana:** ✨ read-only Kibana / OpenSearch Dashboards requests over SAML ([c2bdcd7](https://github.com/toolworksdev/headvpn/commit/c2bdcd73bbc61b8beceadef8c0e35d3c79269544))


### Bug Fixes

* ⬆️ golang.org/x/net v0.62.0 (GO-2026-6860, quadratic html text coalescing) ([10ecc45](https://github.com/toolworksdev/headvpn/commit/10ecc45134d3648eca6fa0d6bdae5c917e457c98))
