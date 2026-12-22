<img src="doc/img/eu_regional_development_fund_horizontal.jpg" width="350" height="200">

# GovSSO integration tests

Tests for GovSSO (both Ory Hydra OIDC and Estonian specific session service component)

## Prerequisites

* Java 21 JDK
* SUT (GovSSO) must be deployed as accessible service
* Some tests require deployment of TARA
* Fetch the tests:
`git clone https://github.com/e-gov/GovSSO-Test`

## Configuring the test

1. Configure the properties file. application.properties file needs to be either in `src/test/resources` directory or
   its location configured with .env file `src/test/resources`. Example of .env file:

```
configuration_base_path=/home/me/IdeaProjects/govsso-configuration
configuration_path=dev-local
```   
The example application.properties file with values are given ../src/test/resource/sample_application.properties

Description of values:

**ssooidcservice** - Hydra OIDC service parameters

**sessionservice** - Estonian specific session service parameters.

**ca-proxyservice** - Foreign country (CA) proxy service configuration for eIDAS authentication tests.

**idp** - Foreign country (CA) identity provider configuration for eIDAS authentication tests.

**taraservice** - login service configuration used for connecting to the authentication service

| Parameter                               | Default                                           | Description                                            |
|-----------------------------------------|---------------------------------------------------|--------------------------------------------------------|
| ssooidcservice.protocol                 | http                                              | Service protocol.                                      |
| ssooidcservice.host                     | oidc-service                                      | Service host.                                          |
| ssooidcservice.port                     | 13444                                             | Service port.                                          |
| ssooidcservice.revocation               | /oauth2/revoke                                    | Session revocation endpoint.                           |
| ssooidcservice.logout                   | /oauth2/sessions/logout                           | Session logout endpoint.                               |
| ssooidcservice.authenticationRequestUrl | /oauth2/auth                                      | OIDC flow start endpoint.                              |
| ssooidcservice.configurationUrl         | /.well-known/openid-configuration                 | OIDC metadata endpoint.                                |
| ssooidcservice.jwksUrl                  | /.well-known/jwks.json                            | Signing key info endpoint.                             |
| ssooidcservice.node.protocol            | https                                             | Service node protocol.                                 |
| ssooidcservice.node.host                | hydra.localhost                                   | Service node host.                                     |
| ssooidcservice.node.port                | 14443                                             | Service node port.                                     |
| ssooidcservice.admin.protocol           | https                                             | Service admin protocol.                                |
| ssooidcservice.admin.host               | hydra.localhost                                   | Service admin host.                                    |
| ssooidcservice.admin.port               | 14445                                             | Service admin port.                                    |
| ssooidcdatabase.protocol                | jdbc                                              | Database protocol.                                     |
| ssooidcdatabase.host                    | oidc-db                                           | Database URL.                                          |
| ssooidcdatabase.port                    | 5432                                              | Database port.                                         |
| ssooidcdatabase.databaseUrl             | /oidc-db                                          | Database endpoint.                                     |
| ssooidcdatabase.username                | username                                          | Database users' username                               |
| ssooidcdatabase.password                | password                                          | Database users' password                               |
| sessionservice.protocol                 | http                                              | Service protocol.                                      |
| sessionservice.host                     | session-service                                   | Service host.                                          |
| sessionservice.port                     | 14080                                             | Service port.                                          |
| sessionservice.node.protocol            | http                                              | Service node protocol.                                 |
| sessionservice.node.host                | session-service                                   | Service node host.                                     |
| sessionservice.node.port                | 14080                                             | Service node port.                                     |
| sessionservice.initUrl                  | /login/init                                       | Service authentication start endpoint.                 |
| sessionservice.continueSessionUrl       | /login/continuesession                            | Service session continuation endpoint.                 |
| sessionservice.reauthenticateUrl        | /login/reauthenticate                             | Service reauthentication endpoint.                     |
| sessionservice.taraCallbackUrl          | /login/taracallback                               | Service authentication redirect endpoint.              |
| sessionservice.loginRejectUrl           | /login/reject                                     | Service cancel authentication endpoint.                |
| sessionservice.logoutInitUrl            | /logout/init                                      | Service logout start endpoint.                         |
| sessionservice.logoutContinueSessionUrl | /logout/continuesession                           | Service logout with continuation endpoint.             |
| sessionservice.logoutEndSessionUrl      | /logout/endsession                                | Service logout with end all sessions endpoint.         |
| sessionservice.consentUrl               | /consent/init                                     | Service consent selection endpoint.                    |
| sessionservice.consentConfirmUrl        | /auth/consent/confirm                             | Service consent confirmation endpoint.                 |
| sessionservice.sessions                 | /admin/sessions                                   | Service sessions endpoint.                             |
| sessionservice.apiKey                   | secret                                            | Service API key.                                       |
| inproxyservice.protocol                 | https                                             | Service protocol.                                      |
| inproxyservice.host                     | inproxy.localhost                                 | Service host.                                          |
| inproxyservice.port                     | 13443                                             | Service port.                                          |
| inproxyservice.node.protocol            | https                                             | Service node protocol.                                 |
| inproxyservice.node.host                | inproxy.localhost                                 | Service node host.                                     |
| inproxyservice.node.port                | 13443                                             | Service node port.                                     |
| adminservice.protocol                   | https                                             | Service protocol.                                      |
| adminservice.host                       | admin.localhost                                   | Service host.                                          |
| adminservice.port                       | 17443                                             | Service port.                                          |
| adminservice.username                   | admin                                             | Admin user for registering mock clients.               |
| adminservice.password                   | admin                                             | Admin user password.                                   |
| enduserselfservice.protocol             | https                                             | Service protocol.                                      |
| enduserselfservice.host                 | enduserselfservice.localhost                      | Service host.                                          |
| enduserselfservice.port                 | 25443                                             | Service port.                                          |
| enduserselfservice.node.protocol        | https                                             | Service node protocol.                                 |
| enduserselfservice.node.host            | enduserselfservice.localhost                      | Service node host.                                     |
| enduserselfservice.node.port            | 25443                                             | Service node port.                                     |
| taraservice.protocol                    | https                                             | Service protocol.                                      |
| taraservice.host                        | login-service-backend                             | Service host.                                          |
| taraservice.port                        | 8444                                              | Service port.                                          |
| taraservice.initUrl                     | https                                             | Authentication start endpoint in login service.        |
| taraservice.midInitUrl                  | /auth/mid/init                                    | Mobile-ID start endpoint.                              |
| taraservice.midPollUrl                  | /auth/mid/poll                                    | Mobile-ID status polling endpoint.                     |
| taraservice.webEidInitUrl               | /auth/id/init                                     | ID-card authentication start endpoint.                 |
| taraservice.webEidLoginUrl              | /auth/id/login                                    | ID-card authentication authToken submit endpoint.      |
| taraservice.sidInitUrl                  | /auth/sid/init                                    | Smart-ID start endpoint.                               |
| taraservice.sidPollUrl                  | /auth/sid/poll                                    | Smart-ID status polling endpoint.                      |
| taraservice.authAcceptUrl               | /auth/accept                                      | Authentication accept endpoint.                        |
| taraservice.authRejectUrl               | /auth/reject                                      | Authentication reject endpoint.                        |
| taraservice.eidasInitUrl                | /auth/eidas/init                                  | eIDAS authentication start endpoint.                   |
| taraservice.eidasCallbackUrl            | /auth/eidas/callback                              | eIDAS authentication return endpoint.                  |
| taraservice.authLegalInitUrl            | /auth/legalperson/init                            | Legal person authentication start endpoint.            |
| taraservice.authLegalPersonUrl          | /auth/legalperson                                 | Legal person selection endpoint.                       |
| taraservice.authLegalConfirmUrl         | /auth/legalperson/confirm                         | Legal person confirmation endpoint.                    |
| taraservice.consentUrl                  | /auth/consent                                     | Authentication consent selection endpoint.             |
| taraservice.consentConfirmUrl           | /auth/consent/confirm                             | Authentication consent confirmation endpoint.          |
| ca-proxyservice.protocol                | https                                             | Service protocol.                                      |
| ca-proxyservice.host                    | eidas-caproxy                                     | Service URL.                                           |
| ca-proxyservice.port                    | 8080                                              | Service port.                                          |
| ca-proxyservice.consentUrl              | /SpecificProxyService/AfterCitizenConsentResponse | Authentication consent endpoint.                       |
| idp.protocol                            | https                                             | Service protocol.                                      |
| idp.host                                | eidas-caproxy                                     | Service URL.                                           |
| idp.port                                | 8081                                              | Service port.                                          |
| idp.responseUrl                         | /IdP/Response                                     | Authentication response endpoint.                      |
| test.clientImport                       | add_missing                                       | Add mock clients before tests: `off`, `add_missing` or `add_and_update`. |
| test.clientImportWaitSeconds            | 12                                                | Wait for InProxy refresh after mock client changes.    |
| test.clientDefaultSecret                | secret                                            | Secret shared by all mock clients.                     |

## Test clients

The mock institution and clients (`institution-mock.json`, `client-mock-*.json` in
`src/test/resources/admin-setup`) belong to this repository. Before the tests, the missing ones are created
through the admin service and their secret is set to `test.clientDefaultSecret`. Existing ones are left as they are,
unless `test.clientImport=add_and_update`, which also updates them to match the files. The value is case-insensitive;
an unknown value fails all tests before any of them runs. The import is reported in Allure as the test case
"Mock client import".
The example clients A–F of the environments are not used by the tests.

For partial local runs, set `test.clientImport=off` and import on demand (as `add_missing` when the setting is `off`) by
running `ClientImportRunner` (`src/test/groovy/ee/ria/govsso/clientimport/ClientImportRunner.groovy`) from the IDE, or:

```bash
mvn test-compile org.codehaus.mojo:exec-maven-plugin:3.5.0:java -Dexec.mainClass=ee.ria.govsso.clientimport.ClientImportRunner -Dexec.classpathScope=test
```

To add a new mock client:

1. Add `client-mock-<name>.json` to `src/test/resources/admin-setup`, with the mock institution in
   `institution_metainfo` and without a secret.
2. Add a `@Lazy static Client mock<Name> = readMockClientJson("client-mock-<name>")` field to `ClientStore` and add it
   to `ClientStore.mockClients()`.

## Test tags

Tests are tagged (Spock `@Tag`) by the external dependency or feature they require, so subsets can be
excluded in environments where that dependency is not available. Tags are filtered at runtime with the
JUnit Platform tag filter (`-DexcludedGroups` to exclude, `-Dgroups` to run only the listed tags).

| Tag                    | Requires                                                                            |
|------------------------|-------------------------------------------------------------------------------------|
| `monitoring`           | Monitoring endpoints on the service nodes and the OIDC service admin port.          |
| `database`             | The OIDC service database reachable by the test (`ssooidcdatabase.*`).              |
| `eidas`                | eIDAS integration (foreign-country authentication through TARA).                    |
| `paasuke`              | Pääsuke reachable by the session service (representee scopes).                      |
| `sid-device-link-mock` | Smart-ID device-link mock service.                                                  |
| `auth-handover`        | Auth handover (secured app clients and handover tokens).                            |
| `slow`                 | Nothing extra; the test waits for a long time (e.g. for a token to expire).         |
| `not-aws`              | Not supported by the AWS setup; kept for on-prem.                                   |

This repository only defines the tags. Which tags to exclude in an environment is decided by that
environment's deployment configuration and passed to the test run as `-DexcludedGroups`. Tag names are
part of that contract: add new tags freely, but do not rename or remove existing ones without updating
the deployments that exclude them.

## Execute tests and generate report

1. To run the tests:

`./mvnw clean test`

2. To check the results:

a) Surefire plugin generates reports in ../target/surefire-reports folder.

b) For a comprehensive report, Allure is
required ([instructions for download.](https://docs.qameta.io/allure/#_installing_a_commandline)). To generate the
report execute:

`allure serve .../GovSSO-Test/allure-results/`

## To see Allure report after running tests in IntelliJ

Configure correct Allure results directory in IntelliJ in order to view Allure report when running tests from IntelliJ

`Run-> Edit configurations-> Templates-> JUnit-> VM Options: -ea -Dallure.results.directory=$ProjectFileDir$/target/allure-results`

And delete all existing run configurations
