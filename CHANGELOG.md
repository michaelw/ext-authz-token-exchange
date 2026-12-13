# Changelog

## [0.7.1](https://github.com/michaelw/ext-authz-token-exchange/compare/v0.7.0...v0.7.1) (2026-12-13)


### Bug Fixes

* **deps:** update kubernetes monorepo to v0.37.4 ([d8c29d2](https://github.com/michaelw/ext-authz-token-exchange/commit/d8c29d28773c0f3381e7e833e7542d88e8e767ab))
* **deps:** update module github.com/onsi/ginkgo/v2 to v2.37.0 ([bca359a](https://github.com/michaelw/ext-authz-token-exchange/commit/bca359ade389439244c5dae4f2ab307d44ed3fa0))
* **deps:** update module google.golang.org/grpc to v1.85.1 ([86913de](https://github.com/michaelw/ext-authz-token-exchange/commit/86913de188f0d436c16aed81b1b9dbaf59ccf1c5))
* **deps:** update module google.golang.org/grpc to v1.86.0 ([3c4bb2c](https://github.com/michaelw/ext-authz-token-exchange/commit/3c4bb2c5c0054b09570c8e7b2b8efb31afae42f9))

## [0.7.0](https://github.com/michaelw/ext-authz-token-exchange/compare/v0.6.2...v0.7.0) (2026-12-09)


### Upgrade Notes

* **JSON logging is now the default.** Set `TOKEN_EXCHANGE_LOG_FORMAT=text` to keep the previous Envoy text format. Review log collectors and alerts: request locations and raw errors are now redacted, and decision events can increase log volume.
* Invalid or oversized `WWW-Authenticate` values now fail closed. Valid values retain their order and content.
* OpenTelemetry token endpoint spans are named `POST` instead of `HTTP POST`. Review gRPC status filters and HTTP metric opt-ins before upgrading dashboards.

See the [0.7.0 migration guide](https://github.com/michaelw/ext-authz-token-exchange/blob/v0.7.0/docs/release-0.7.0.md) and [compatibility notes](https://github.com/michaelw/ext-authz-token-exchange/blob/v0.7.0/COMPATIBILITY.md) for details.

### Features

* **apigee:** add managed gateway integration and operating workflows ([71899ab](https://github.com/michaelw/ext-authz-token-exchange/commit/71899ab4de74db0436a3c8183d17d3a689467fdd))


### Bug Fixes

* **apigee:** isolate trust anchors and verify live trace continuity ([7d3c24d](https://github.com/michaelw/ext-authz-token-exchange/commit/7d3c24db6e0fc3b5c644e9b0f38d9c0b0433103d))
* **ci:** use starter-pack with the current Istio chart repository ([759156e](https://github.com/michaelw/ext-authz-token-exchange/commit/759156e3b243b190a64303792d240ce2d8d97b47))
* **ci:** use the supported Istio chart repository for all smoke tests ([8838c3b](https://github.com/michaelw/ext-authz-token-exchange/commit/8838c3bf03a47112108f79128ec70f6c3cfbc1f0))
* **deps:** reconcile compatible Go dependency updates ([7f07cf4](https://github.com/michaelw/ext-authz-token-exchange/commit/7f07cf414573a2e214ccfd6bdf1e90426da4a123))
* **deps:** update kubernetes monorepo to v0.37.3 ([007f4c0](https://github.com/michaelw/ext-authz-token-exchange/commit/007f4c0fe0f864f297e24f1899d1450f59be5f80))
* **deps:** update module github.com/coreos/go-oidc/v3 to v3.22.0 ([7f1d94a](https://github.com/michaelw/ext-authz-token-exchange/commit/7f1d94ad7a6da08964d3b2ef2cc4161d5bac09e1))
* **deps:** update module github.com/onsi/ginkgo/v2 to v2.35.0 ([9babda5](https://github.com/michaelw/ext-authz-token-exchange/commit/9babda5d2e0eca7978bdbea412bce372272ed081))
* **deps:** update opentelemetry-go monorepo to v1.48.0 ([6f2ce10](https://github.com/michaelw/ext-authz-token-exchange/commit/6f2ce10759f10a53b0b7b947ca6daf1c945a21f0))
* **deps:** update opentelemetry-go-contrib monorepo to v0.73.0 ([08da249](https://github.com/michaelw/ext-authz-token-exchange/commit/08da249574b9aa2b23fadaaca83778c26110e9e2))
* **development:** preserve smoke isolation and staged TLS readiness ([071c4e3](https://github.com/michaelw/ext-authz-token-exchange/commit/071c4e3285bc6422641da346dcb8e75566b05934))
* **test:** upgrade Keycloak to remove vulnerable Brotli4j ([da5d8f1](https://github.com/michaelw/ext-authz-token-exchange/commit/da5d8f14341df99d3290f446f5f41ba9e8fefa52))
* **tracing:** select gateway parents before starting RPC spans ([74201f5](https://github.com/michaelw/ext-authz-token-exchange/commit/74201f5ec716cc52b6f635109daa3af0e9d9c01a))
* **workflows:** reuse active tooling and preserve local gateway discovery ([c2656cc](https://github.com/michaelw/ext-authz-token-exchange/commit/c2656cca7d8c2c2a60fb4e47b5567a6b9ac2a1b6))

## [0.6.2](https://github.com/michaelw/ext-authz-token-exchange/compare/v0.6.1...v0.6.2) (2026-11-04)


### Bug Fixes

* **deps:** update google.golang.org/genproto/googleapis/rpc digest to 2ffab32 ([#126](https://github.com/michaelw/ext-authz-token-exchange/issues/126)) ([67bed97](https://github.com/michaelw/ext-authz-token-exchange/commit/67bed9719a5563aec2b6079265154f9b53956c13))
* **deps:** update kubernetes monorepo to v0.37.2 ([c0595b6](https://github.com/michaelw/ext-authz-token-exchange/commit/c0595b68b46c27b688afebc42380c7372f68e900))
* **deps:** update module github.com/onsi/ginkgo/v2 to v2.34.0 ([#300](https://github.com/michaelw/ext-authz-token-exchange/issues/300)) ([b2687b0](https://github.com/michaelw/ext-authz-token-exchange/commit/b2687b004be91221932298ec313682a6af10419f))
* **deps:** update module google.golang.org/grpc to v1.85.0 ([bc33dee](https://github.com/michaelw/ext-authz-token-exchange/commit/bc33deedee1a1ff4f5e1993ed24797b59c78f53c))

## [0.6.1](https://github.com/michaelw/ext-authz-token-exchange/compare/v0.6.0...v0.6.1) (2026-11-03)


### Bug Fixes

* **chart:** isolate ext_proc filter from InferencePool overrides ([675615d](https://github.com/michaelw/ext-authz-token-exchange/commit/675615ded8a28b859cfad366862348f709afe80f))
* **deps:** update kubernetes monorepo to v0.36.4 ([#224](https://github.com/michaelw/ext-authz-token-exchange/issues/224)) ([346e4f7](https://github.com/michaelw/ext-authz-token-exchange/commit/346e4f73a50cb8ebd7cc5802df9cb8e03832a604))
* **deps:** update kubernetes monorepo to v0.37.0 ([#230](https://github.com/michaelw/ext-authz-token-exchange/issues/230)) ([7ba50ab](https://github.com/michaelw/ext-authz-token-exchange/commit/7ba50ab8f222e8ea8cb282164a189b56c540ab5a))
* **deps:** update kubernetes monorepo to v0.37.1 ([41a6c42](https://github.com/michaelw/ext-authz-token-exchange/commit/41a6c421865005c834924c91d97d44466e283c45))
* **deps:** update module github.com/coreos/go-oidc/v3 to v3.21.0 ([d306d8e](https://github.com/michaelw/ext-authz-token-exchange/commit/d306d8eb59fdd263fff14ddc17d486a0b3b40177))
* **deps:** update module github.com/envoyproxy/go-control-plane/envoy to v1.39.0 ([#217](https://github.com/michaelw/ext-authz-token-exchange/issues/217)) ([ff185c4](https://github.com/michaelw/ext-authz-token-exchange/commit/ff185c498d27675df33a8b94b8d37f626dba5a57))
* **deps:** update module github.com/envoyproxy/go-control-plane/envoy to v1.40.0 ([98add40](https://github.com/michaelw/ext-authz-token-exchange/commit/98add40ff042753a6b7ef4c45411f6ccab3f650a))
* **deps:** update module github.com/onsi/ginkgo/v2 to v2.32.1 ([#211](https://github.com/michaelw/ext-authz-token-exchange/issues/211)) ([e54a0b3](https://github.com/michaelw/ext-authz-token-exchange/commit/e54a0b3ef21c491fae489b91c77f00b9db90aaff))
* **deps:** update module github.com/onsi/ginkgo/v2 to v2.32.2 ([4fb16bc](https://github.com/michaelw/ext-authz-token-exchange/commit/4fb16bcb8b6744a4cd9146a5910bbdb4b02dc484))
* **deps:** update module github.com/onsi/ginkgo/v2 to v2.33.0 ([2bfe9d7](https://github.com/michaelw/ext-authz-token-exchange/commit/2bfe9d747374725fbdaa0dff0e6300f24cfa7e71))
* **deps:** update module github.com/onsi/ginkgo/v2 to v2.33.1 ([5ab80a0](https://github.com/michaelw/ext-authz-token-exchange/commit/5ab80a07b480dbd1c4beda28c37eda8a19fbcc73))
* **deps:** update module github.com/onsi/gomega to v1.43.0 ([#231](https://github.com/michaelw/ext-authz-token-exchange/issues/231)) ([ec218a9](https://github.com/michaelw/ext-authz-token-exchange/commit/ec218a950f391ad7a8e7ba4e372ba7d5177f2711))
* **deps:** update module github.com/onsi/gomega to v1.43.1 ([ce894be](https://github.com/michaelw/ext-authz-token-exchange/commit/ce894be10e1db59ffe18dc523ce4d8bf5d1c5f9b))
* **deps:** update module github.com/onsi/gomega to v1.44.0 ([fe6b9de](https://github.com/michaelw/ext-authz-token-exchange/commit/fe6b9de07d4281f3ba3f85bd03a7da890d58a37b))
* **deps:** update module github.com/prometheus/client_golang to v1.24.1 ([#192](https://github.com/michaelw/ext-authz-token-exchange/issues/192)) ([de8606e](https://github.com/michaelw/ext-authz-token-exchange/commit/de8606e4ad03428e39dc61e92432aae6976c93ef))
* **deps:** update module github.com/prometheus/client_golang to v1.25.0 ([f4e47cd](https://github.com/michaelw/ext-authz-token-exchange/commit/f4e47cd0b9b3990579ea33b95290f66ca5190e08))
* **deps:** update module github.com/prometheus/client_model to v0.6.3 ([64f356f](https://github.com/michaelw/ext-authz-token-exchange/commit/64f356f4335857f081920c04d5868f3abb9b4658))
* **deps:** update module go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc to v1.47.0 ([819485e](https://github.com/michaelw/ext-authz-token-exchange/commit/819485ea3cbfc77c9cd9a01bb771a0eb800a014f))
* **deps:** update module google.golang.org/grpc to v1.83.0 ([#202](https://github.com/michaelw/ext-authz-token-exchange/issues/202)) ([2370322](https://github.com/michaelw/ext-authz-token-exchange/commit/2370322471a26b652367c3c438d52861de0757c2))
* **deps:** update module google.golang.org/grpc to v1.83.1 ([#219](https://github.com/michaelw/ext-authz-token-exchange/issues/219)) ([95818fc](https://github.com/michaelw/ext-authz-token-exchange/commit/95818fc34c15fa1f59b327242a5fe9cbd21e2e07))
* **deps:** update module google.golang.org/grpc to v1.83.2 ([#227](https://github.com/michaelw/ext-authz-token-exchange/issues/227)) ([0f671d5](https://github.com/michaelw/ext-authz-token-exchange/commit/0f671d51a33f7edc08e2f4861a09de14b376857b))
* **deps:** update module google.golang.org/grpc to v1.84.0 ([4b1c23c](https://github.com/michaelw/ext-authz-token-exchange/commit/4b1c23c0514458d0f16d17fe8e188f3da4f1aad5))
* **deps:** update module google.golang.org/protobuf to v1.36.12 ([#209](https://github.com/michaelw/ext-authz-token-exchange/issues/209)) ([459ae78](https://github.com/michaelw/ext-authz-token-exchange/commit/459ae78020b994e69429ed8c85ab514b0cdf529c))
* **deps:** update opentelemetry-go monorepo to v1.45.0 ([#204](https://github.com/michaelw/ext-authz-token-exchange/issues/204)) ([236ada4](https://github.com/michaelw/ext-authz-token-exchange/commit/236ada4383276af47a805f87f427c46208809716))
* **deps:** update opentelemetry-go monorepo to v1.46.0 ([#228](https://github.com/michaelw/ext-authz-token-exchange/issues/228)) ([76c7367](https://github.com/michaelw/ext-authz-token-exchange/commit/76c736765bd418bf7c4cf656b7d6e4b89022ce5e))
* **deps:** update opentelemetry-go monorepo to v1.47.0 ([e4ff74a](https://github.com/michaelw/ext-authz-token-exchange/commit/e4ff74ae4997f8685a26e7dd48bd9cbcba0660ec))
* **deps:** update opentelemetry-go-contrib monorepo to v0.70.0 ([#205](https://github.com/michaelw/ext-authz-token-exchange/issues/205)) ([b3008f5](https://github.com/michaelw/ext-authz-token-exchange/commit/b3008f58d72212b98a1213fccdb26bc2d033801b))
* **deps:** update opentelemetry-go-contrib monorepo to v0.71.0 ([#229](https://github.com/michaelw/ext-authz-token-exchange/issues/229)) ([d621c01](https://github.com/michaelw/ext-authz-token-exchange/commit/d621c01709e1bf903e4a2b4a262c6933f36076e8))
* **deps:** update opentelemetry-go-contrib monorepo to v0.72.0 ([b7f9ec9](https://github.com/michaelw/ext-authz-token-exchange/commit/b7f9ec9d4b59faa5d01f611729434ba8c2121f3a))

## [0.6.0](https://github.com/michaelw/ext-authz-token-exchange/compare/v0.5.2...v0.6.0) (2026-07-23)


### Features

* **deploy:** add existing-gateway GKE platform and app profiles ([#176](https://github.com/michaelw/ext-authz-token-exchange/issues/176)) ([f15db70](https://github.com/michaelw/ext-authz-token-exchange/commit/f15db706ad056a067c5a1db896063a145101ed92))


### Bug Fixes

* **deps:** update kubernetes monorepo to v0.36.3 ([#189](https://github.com/michaelw/ext-authz-token-exchange/issues/189)) ([180f18e](https://github.com/michaelw/ext-authz-token-exchange/commit/180f18e0220713af8496a5884c24c6933aafc91c))
* **deps:** update module github.com/prometheus/client_golang to v1.24.0 ([#185](https://github.com/michaelw/ext-authz-token-exchange/issues/185)) ([0f3d2cf](https://github.com/michaelw/ext-authz-token-exchange/commit/0f3d2cfb39c91eec640e2aa2c12d73f95ea8c456))

## [0.5.2](https://github.com/michaelw/ext-authz-token-exchange/compare/v0.5.1...v0.5.2) (2026-07-16)


### Bug Fixes

* **deps:** update kubernetes monorepo to v0.36.2 ([#134](https://github.com/michaelw/ext-authz-token-exchange/issues/134)) ([d66fb4b](https://github.com/michaelw/ext-authz-token-exchange/commit/d66fb4be3bf54fcfb6c8792be91c3c2474cf8e6d))
* **deps:** update module github.com/coreos/go-oidc/v3 to v3.19.0 ([#141](https://github.com/michaelw/ext-authz-token-exchange/issues/141)) ([c1307fa](https://github.com/michaelw/ext-authz-token-exchange/commit/c1307fa42a104c867c7cdc19b2924879a956ddaa))
* **deps:** update module github.com/coreos/go-oidc/v3 to v3.20.0 ([#171](https://github.com/michaelw/ext-authz-token-exchange/issues/171)) ([3f88886](https://github.com/michaelw/ext-authz-token-exchange/commit/3f8888629977361d375bce7fb792b89fdb49be39))
* **deps:** update module github.com/onsi/ginkgo/v2 to v2.31.0 ([#136](https://github.com/michaelw/ext-authz-token-exchange/issues/136)) ([c75c779](https://github.com/michaelw/ext-authz-token-exchange/commit/c75c7797c43a39f3cf67bdaa89aaa944e2617bdb))
* **deps:** update module github.com/onsi/ginkgo/v2 to v2.32.0 ([#144](https://github.com/michaelw/ext-authz-token-exchange/issues/144)) ([a9bec74](https://github.com/michaelw/ext-authz-token-exchange/commit/a9bec74eeb03b418d6a9334e8a60447b57443bc4))
* **deps:** update module github.com/onsi/gomega to v1.42.0 ([#137](https://github.com/michaelw/ext-authz-token-exchange/issues/137)) ([ca3b361](https://github.com/michaelw/ext-authz-token-exchange/commit/ca3b36152f626c72d38e1cc1117f713819499ea7))
* **deps:** update module github.com/onsi/gomega to v1.42.1 ([#146](https://github.com/michaelw/ext-authz-token-exchange/issues/146)) ([9120e12](https://github.com/michaelw/ext-authz-token-exchange/commit/9120e12ad7bd2764d5125cf0d6e0fe014443d394))
* **deps:** update module google.golang.org/grpc to v1.82.0 ([#155](https://github.com/michaelw/ext-authz-token-exchange/issues/155)) ([7ddc1ba](https://github.com/michaelw/ext-authz-token-exchange/commit/7ddc1ba5f00c3ef251d7e2a35e74dac440ad14a8))
* **deps:** update module google.golang.org/grpc to v1.82.1 ([#177](https://github.com/michaelw/ext-authz-token-exchange/issues/177)) ([c0d8fa0](https://github.com/michaelw/ext-authz-token-exchange/commit/c0d8fa0e165317ff41b32e7ba6793e38cf7afeb6))
* **server:** log ext_proc streams ([#179](https://github.com/michaelw/ext-authz-token-exchange/issues/179)) ([81c8030](https://github.com/michaelw/ext-authz-token-exchange/commit/81c80300e2a958bfe9c7cee17be549f71b45ed40))

## [0.5.1](https://github.com/michaelw/ext-authz-token-exchange/compare/v0.5.0...v0.5.1) (2026-06-12)


### Bug Fixes

* **deps:** update module github.com/onsi/ginkgo/v2 to v2.30.0 ([#133](https://github.com/michaelw/ext-authz-token-exchange/issues/133)) ([c9aca88](https://github.com/michaelw/ext-authz-token-exchange/commit/c9aca8817bca128451fbbc975087d611db475980))
* **deps:** update opentelemetry-go-contrib monorepo to v0.69.0 ([#107](https://github.com/michaelw/ext-authz-token-exchange/issues/107)) ([0e0f94f](https://github.com/michaelw/ext-authz-token-exchange/commit/0e0f94fe812635f43e787827c4130bac166d5af1))
* **devspace:** ignore nil starter-pack values ([#128](https://github.com/michaelw/ext-authz-token-exchange/issues/128)) ([69da433](https://github.com/michaelw/ext-authz-token-exchange/commit/69da43352e03bd4f3602402587f161d69bd3b400))
* **e2e:** default local keycloak route ([#129](https://github.com/michaelw/ext-authz-token-exchange/issues/129)) ([82ed719](https://github.com/michaelw/ext-authz-token-exchange/commit/82ed71972dc8abbde56a6cfa2a13361ecee1fe0f))
* **server:** preserve ext-proc raw header mutations ([00b810c](https://github.com/michaelw/ext-authz-token-exchange/commit/00b810cbafdef2b819147ecbaa4a702adb5cd62f))
* **server:** use string header values for authz mutations ([00b810c](https://github.com/michaelw/ext-authz-token-exchange/commit/00b810cbafdef2b819147ecbaa4a702adb5cd62f))

## [0.5.0](https://github.com/michaelw/ext-authz-token-exchange/compare/v0.4.1...v0.5.0) (2026-06-03)


### Features

* **plugin:** add GKE Service Extensions gateway mode ([7fbc829](https://github.com/michaelw/ext-authz-token-exchange/commit/7fbc82919159ebaed720366e82675804b6b11827))


### Bug Fixes

* **deps:** update opentelemetry-go monorepo to v1.44.0 ([#105](https://github.com/michaelw/ext-authz-token-exchange/issues/105)) ([4d94cdd](https://github.com/michaelw/ext-authz-token-exchange/commit/4d94cddb363f78f3e229a9dd343d38bfdee3313c))

## [0.4.1](https://github.com/michaelw/ext-authz-token-exchange/compare/v0.4.0...v0.4.1) (2026-05-19)


### Bug Fixes

* **deps:** update google.golang.org/genproto/googleapis/rpc digest to 037a81a ([#92](https://github.com/michaelw/ext-authz-token-exchange/issues/92)) ([c5a0344](https://github.com/michaelw/ext-authz-token-exchange/commit/c5a034448086dcbe75d99bacf4a92d734e3f0f00))
* **docker:** set build cache ownership ([01c3a11](https://github.com/michaelw/ext-authz-token-exchange/commit/01c3a11be0f2c4bbf85117c132021786a3495607))
* **docker:** set build cache ownership ([c5f0370](https://github.com/michaelw/ext-authz-token-exchange/commit/c5f03709d9a70938223bfdf85d5493473060c358))

## [0.4.0](https://github.com/michaelw/ext-authz-token-exchange/compare/v0.3.0...v0.4.0) (2026-05-18)


### Features

* **chart:** add Ext AuthZ Grafana dashboard ([573fa4c](https://github.com/michaelw/ext-authz-token-exchange/commit/573fa4cc0d2407f5dbbc113fc22b9526ba742a25))
* **chart:** add gateway authz observability wiring ([85141c4](https://github.com/michaelw/ext-authz-token-exchange/commit/85141c4a5e17b43d517ed2bb807fbc52883ebfd0))
* **exchange:** add named issuer profiles ([71e9477](https://github.com/michaelw/ext-authz-token-exchange/commit/71e94776d517110236357421881b245c0ff94aec))
* **observability:** add ext-authz RED metrics ([48abc1a](https://github.com/michaelw/ext-authz-token-exchange/commit/48abc1a681697606689379e543994b17fcae3bbd))


### Bug Fixes

* **deps:** update google.golang.org/genproto/googleapis/rpc digest to 3700d41 ([09a789e](https://github.com/michaelw/ext-authz-token-exchange/commit/09a789efb8ecaa4db36e64b8924bc8634f9e9446))
* **deps:** update google.golang.org/genproto/googleapis/rpc digest to 3700d41 ([e80d8cd](https://github.com/michaelw/ext-authz-token-exchange/commit/e80d8cd63994eb45b80d4ce198d3da5bb984f408))
* **deps:** update kubernetes monorepo to v0.36.1 ([76759a0](https://github.com/michaelw/ext-authz-token-exchange/commit/76759a0ebc2b4bb9bcc970dac857412e7191224c))
* **deps:** update kubernetes monorepo to v0.36.1 ([a053cb1](https://github.com/michaelw/ext-authz-token-exchange/commit/a053cb169267c2b34129271a66ab108244911cfe))
* **deps:** update module github.com/onsi/ginkgo/v2 to v2.29.0 ([da33da6](https://github.com/michaelw/ext-authz-token-exchange/commit/da33da6581ec251a148886cbfb76179f83f7b3c1))
* **deps:** update module github.com/onsi/ginkgo/v2 to v2.29.0 ([e28c641](https://github.com/michaelw/ext-authz-token-exchange/commit/e28c6417a495dbe5b5539c8e3d6cf51afc7349df))
* **deps:** update module github.com/onsi/ginkgo/v2 to v2.29.0 ([#87](https://github.com/michaelw/ext-authz-token-exchange/issues/87)) ([da33da6](https://github.com/michaelw/ext-authz-token-exchange/commit/da33da6581ec251a148886cbfb76179f83f7b3c1))
* **deps:** update module github.com/onsi/gomega to v1.41.0 ([f5df416](https://github.com/michaelw/ext-authz-token-exchange/commit/f5df4169978a226393d0130ee0b52a0415819292))
* **deps:** update module github.com/onsi/gomega to v1.41.0 ([491bb8a](https://github.com/michaelw/ext-authz-token-exchange/commit/491bb8a8221e11df214f35cd12122cc2101b11f7))
* **deps:** update module github.com/onsi/gomega to v1.41.0 ([#88](https://github.com/michaelw/ext-authz-token-exchange/issues/88)) ([f5df416](https://github.com/michaelw/ext-authz-token-exchange/commit/f5df4169978a226393d0130ee0b52a0415819292))
* **deps:** update module google.golang.org/grpc to v1.81.1 ([952a441](https://github.com/michaelw/ext-authz-token-exchange/commit/952a44138d9ac79d5182ab01b80af47a8c5dff99))
* **deps:** update module google.golang.org/grpc to v1.81.1 ([1f57c06](https://github.com/michaelw/ext-authz-token-exchange/commit/1f57c06b36b47616287a9c23611d3432ae293e2b))
* **deps:** update module google.golang.org/grpc to v1.81.1 ([#86](https://github.com/michaelw/ext-authz-token-exchange/issues/86)) ([952a441](https://github.com/michaelw/ext-authz-token-exchange/commit/952a44138d9ac79d5182ab01b80af47a8c5dff99))
* **renovate:** block indirect Go major bumps ([2bccea7](https://github.com/michaelw/ext-authz-token-exchange/commit/2bccea744c193d135376eb277a81a79fafae27ee))
* **renovate:** block indirect Go major bumps ([19408f8](https://github.com/michaelw/ext-authz-token-exchange/commit/19408f811e01a164a198dfbb0291700c757fe847))
* **renovate:** rebase automerged update PRs ([59fcfcb](https://github.com/michaelw/ext-authz-token-exchange/commit/59fcfcb13405394c8e98381c17fbad7d3c13e953))
* **tracing:** suppress health check spans ([ca5601b](https://github.com/michaelw/ext-authz-token-exchange/commit/ca5601bf6ed2c093e376383301fe7fbc970f9360))
* **tracing:** suppress health check spans ([ef8b816](https://github.com/michaelw/ext-authz-token-exchange/commit/ef8b81601a88c07bc538177aaaf1abec20332167))

## [0.3.0](https://github.com/michaelw/ext-authz-token-exchange/compare/v0.2.0...v0.3.0) (2026-05-08)


### Features

* add OpenTelemetry tracing tutorial ([292d15d](https://github.com/michaelw/ext-authz-token-exchange/commit/292d15db1f52ad9148abd074c940759c128a6b5c))
* **demo:** add explicit dashboard input token workflow ([2894908](https://github.com/michaelw/ext-authz-token-exchange/commit/2894908d44a8959619030747fde955648a0df935))
* **demo:** detect issuer scenarios for dashboard ([e398094](https://github.com/michaelw/ext-authz-token-exchange/commit/e39809451a233406f59cf7983f344e20f51c6165))
* **demo:** make scenario input tokens explicit ([9f8af6a](https://github.com/michaelw/ext-authz-token-exchange/commit/9f8af6a0a614a97c691d3206c89ea56fe62d4a2d))
* **demo:** verify dashboard input token signatures ([8958044](https://github.com/michaelw/ext-authz-token-exchange/commit/895804452d4d46fd823025848a9f7d6fabd24102))
* **e2e:** add keycloak token exchange profile ([489e87c](https://github.com/michaelw/ext-authz-token-exchange/commit/489e87c85e6fb2e7625d173113480943d6fdb8f0))
* **e2e:** add Keycloak token exchange profile ([6113d4f](https://github.com/michaelw/ext-authz-token-exchange/commit/6113d4ffb97e0f52a5203026fd34131b48388e4a))
* **e2e:** require explicit scenario behavior ([09d2aa7](https://github.com/michaelw/ext-authz-token-exchange/commit/09d2aa75fed1dafebdffd0154b6c7d0750620750))
* **tracing:** add OpenTelemetry token exchange spans ([ecd1e40](https://github.com/michaelw/ext-authz-token-exchange/commit/ecd1e40fc016c43c344dd85d722e2d9a205bc493))


### Bug Fixes

* **ci:** publish chart under ghcr charts namespace ([4f0f5ef](https://github.com/michaelw/ext-authz-token-exchange/commit/4f0f5efb9fe7a7af0a19d60cfaee2fd683d37218))
* **ci:** publish chart under ghcr charts namespace ([553804b](https://github.com/michaelw/ext-authz-token-exchange/commit/553804b8ab4d9de2a08845f7889661d29d98c01c))
* **dashboard:** align scenario inspector layout ([9cba98d](https://github.com/michaelw/ext-authz-token-exchange/commit/9cba98d8c8ffdaf5c6e15d546cfbe8b521c68dba))
* **dashboard:** clarify scenario and API status ([7335888](https://github.com/michaelw/ext-authz-token-exchange/commit/7335888d895faa08fda1c664d19af7c9274b01a2))
* **dashboard:** lazily fetch generated scenario tokens ([e736634](https://github.com/michaelw/ext-authz-token-exchange/commit/e736634f8681cb370c34836459714d05905fe019))
* **devspace:** self-hold local issuer profiles ([a6202c5](https://github.com/michaelw/ext-authz-token-exchange/commit/a6202c5d8312a563281ac8414096c7c41217846c))
* **renovate:** apply gomod tidy globally ([b9ac510](https://github.com/michaelw/ext-authz-token-exchange/commit/b9ac510be7bd4b23e2c0e2873275f8e7911d37ad))
* **renovate:** apply gomod tidy globally ([e211e1b](https://github.com/michaelw/ext-authz-token-exchange/commit/e211e1b2b2ffaf5c920daf66f7d5b5661996a77e))

## [0.2.0](https://github.com/michaelw/ext-authz-token-exchange/compare/v0.1.0...v0.2.0) (2026-05-07)


### Features

* **charts:** split plugin and demo helm releases ([130dd96](https://github.com/michaelw/ext-authz-token-exchange/commit/130dd9671e1c83febef50f836d7ea36591369606))
* **demo:** report live deployment status ([ab72cb5](https://github.com/michaelw/ext-authz-token-exchange/commit/ab72cb585bc44b523ae10c5048690b966aced086))
* **policy:** adopt nested match and exchange schema ([28be7a1](https://github.com/michaelw/ext-authz-token-exchange/commit/28be7a11f34a2e8ff592bfa4229d4a0c5ceb5736))


### Bug Fixes

* **chart:** use env for runtime configuration ([c4c3515](https://github.com/michaelw/ext-authz-token-exchange/commit/c4c351538088dd8d0c5618e69314d201c4d860a3))
* **chart:** use env for runtime configuration ([a835889](https://github.com/michaelw/ext-authz-token-exchange/commit/a8358897daf520610d64eecaf9e62d3b3079a330))
* **ci:** use app token for release please ([d3b444e](https://github.com/michaelw/ext-authz-token-exchange/commit/d3b444e79a3c07a31be5c6ef09ce79f36855956c))
* **ci:** use app token for release please ([a468b2e](https://github.com/michaelw/ext-authz-token-exchange/commit/a468b2e89ee87b5e3dc8e5e554a5dc7662baa328))
* **server:** clarify health check logging ([9cf2b4c](https://github.com/michaelw/ext-authz-token-exchange/commit/9cf2b4c74dfae3565fce5957d6ffde537ed0460b))
* **server:** clarify health check logging ([ae68013](https://github.com/michaelw/ext-authz-token-exchange/commit/ae6801336ca078241d44e94c87d5a670fb2c485f))
