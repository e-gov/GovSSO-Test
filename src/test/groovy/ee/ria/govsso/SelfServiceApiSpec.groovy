package ee.ria.govsso

import com.nimbusds.jwt.JWTClaimsSet
import ee.ria.govsso.database.DatabaseConnection
import ee.ria.govsso.database.SqlQueries
import ee.ria.govsso.model.ErrorMessage
import ee.ria.govsso.step.SessionAdminSteps
import ee.ria.govsso.util.ErrorValidator
import io.qameta.allure.Feature
import io.restassured.response.Response
import org.hamcrest.Matcher
import spock.lang.Isolated
import spock.lang.Issue
import spock.lang.Tag
import spock.lang.Unroll

import java.net.http.HttpResponse
import java.time.Instant
import java.time.OffsetDateTime
import java.time.format.DateTimeFormatter

import static ee.ria.govsso.util.ServiceUrls.INPROXY_SERVICE
import static ee.ria.govsso.util.ServiceUrls.SESSION_SERVICE
import static org.hamcrest.MatcherAssert.assertThat
import static org.hamcrest.Matchers.*

@Isolated
class SelfServiceApiSpec extends GovSsoOidcSpecification {

    static final SUBJECT = "EE38001085718"
    static final NONVALID_SESSION_UUID = "76474092-655e-4897-8aba-d6bb568fee4d"
    // Proxies in front of InProxy (Cloudflare, F5) may normalise or refuse the path themselves
    private static final Matcher<Integer> CLIENT_ERROR = both(greaterThanOrEqualTo(400)) & lessThan(500)

    private static final String WINDOWS_CHROME_USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"
    private static final String ANDROID_CHROME_USER_AGENT = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Mobile Safari/537.36"
    private static final String MAC_SAFARI_USER_AGENT = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15"
    private static final String IPHONE_SAFARI_USER_AGENT = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1"
    private static final String LINUX_FIREFOX_USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
    private static final String WINDOWS_EDGE_USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36 Edg/136.0.0.0"
    private static final String LINUX_UNKNOWN_BROWSER_USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 UnknownBrowser/1.0"
    private static final String UNKNOWN_OS_AND_BROWSER_USER_AGENT = "SomeClient/1.0"

    Flow flow2 = new Flow()

    def setupSpec() {
        // Leftover flows of the subject; skipped where the database is not reachable (setup() still ends the sessions)
        Flow setupFlow = new Flow()
        if (DatabaseConnection.isConfigured(setupFlow)) {
            DatabaseConnection.getSql(setupFlow).withCloseable { setupSql ->
                SqlQueries.deleteFlowsForSubject(setupSql, SUBJECT)
            }
        }
    }

    def setup() {
        wireFlow(flow2)
        SessionAdminSteps.deleteSessions(flow, SUBJECT)
    }

    @Feature("SELF_SERVICE_API")
    @Tag("database")
    def "GET sessions returns information of valid sessions for subject"() {
        given: "Create a session"
        flow.userAgent = WINDOWS_CHROME_USER_AGENT
        Response session = Steps.authenticateWithIdCardInGovSso(flow)

        JWTClaimsSet claims = OpenIdUtils.verifyTokenAndReturnSignedJwtObject(flow, session.body.path("id_token")).JWTClaimsSet
        String sessionId = [claims.getClaim("sid")]
        Instant authenticatedAt = claims.getDateClaim("auth_time").toInstant()
        Instant requestedAt = claims.getDateClaim("rat").toInstant()

        Integer consentRememberFor = SqlQueries.getConsentRememberFor(sql, flow.consentChallenge)
        Instant expiresAt = requestedAt.plusSeconds(consentRememberFor)
        Instant lastUpdatedAt = expiresAt.minusSeconds(900)

        when: "GET session information"
        Response sessionInfo = SessionAdminSteps.getSessions(flow, SUBJECT)

        then: "GET request is successful and correct response payload is returned"
        assertThat("User has a single session with correct session ID", sessionInfo.path("session_id").toString(), is(sessionId))
        assertThat("Authenticated_at is present", sessionInfo.path("authenticated_at[0]").toString(), is(authenticatedAt.toString()))
        assertThat("Ip_info is present", sessionInfo.path("ip_infos[0]"), hasSize(1))
        assertThat("Ip_address is present", sessionInfo.path("ip_infos[0][0].ip_address"), not(emptyString()))
        assertThat("Correct user_agent", sessionInfo.path("user_agent[0]"), is(WINDOWS_CHROME_USER_AGENT))
        assertThat("Correct os", sessionInfo.path("os[0]"), is("Windows"))
        assertThat("Correct browser", sessionInfo.path("browser[0]"), is("Chrome"))
        assertThat("Correct client_names values", sessionInfo.path("services.client_names[0][0]"), allOf(hasEntry("et", "Teenusenimi Mock A"), hasEntry("en", "Service name Mock A"), hasEntry("ru", "Название службы Mock A")))
        assertThat("Correct services.authenticated_at value", sessionInfo.path("services.authenticated_at[0][0]").toString(), is(requestedAt.toString()))
        assertThat("Correct services.expires_at value", sessionInfo.path("services.expires_at[0][0]").toString(), is(expiresAt.toString()))
        assertThat("Correct services.last_updated_at value", sessionInfo.path("services.last_updated_at[0][0]").toString(), is(lastUpdatedAt.toString()))
    }

    @Feature("SELF_SERVICE_API")
    def "GET sessions returns correct device info for #description user agent"() {
        given: "Create a session"
        flow.userAgent = userAgent
        Steps.authenticateWithIdCardInGovSso(flow)

        when: "GET session information"
        Response sessionInfo = SessionAdminSteps.getSessions(flow, SUBJECT)

        then: "Device info reflects the user agent"
        assertThat("Correct user_agent", sessionInfo.path("user_agent[0]"), is(userAgent))
        assertThat("Correct os", sessionInfo.path("os[0]"), is(expectedOs))
        assertThat("Correct browser", sessionInfo.path("browser[0]"), is(expectedBrowser))

        where:
        description              | userAgent                         | expectedOs | expectedBrowser
        "Android Chrome"         | ANDROID_CHROME_USER_AGENT         | "Android"  | "Chrome Mobile"
        "Mac Safari"             | MAC_SAFARI_USER_AGENT             | "Mac OS X" | "Safari"
        "iPhone Safari"          | IPHONE_SAFARI_USER_AGENT          | "iOS"      | "Mobile Safari"
        "Linux Firefox"          | LINUX_FIREFOX_USER_AGENT          | "Linux"    | "Firefox"
        "Windows Edge"           | WINDOWS_EDGE_USER_AGENT           | "Windows"  | "Edge"
        "Linux unknown browser"  | LINUX_UNKNOWN_BROWSER_USER_AGENT  | "Linux"    | null
        "unknown OS and browser" | UNKNOWN_OS_AND_BROWSER_USER_AGENT | null       | null
    }

    @Feature("SELF_SERVICE_API")
    @Tag("not-aws")
    def "GET sessions returns correct ip_country for #description"() {
        given: "Create a session with a specific CF-IPCountry header value"
        flow.ipCountry = ipCountry
        Steps.authenticateWithIdCardInGovSso(flow)

        when: "GET session information"
        Response sessionInfo = SessionAdminSteps.getSessions(flow, SUBJECT)

        then: "ip_country reflects the expected value"
        assertThat("Correct ip_country", sessionInfo.path("ip_infos[0][0].country"), is(expectedCountry))

        where:
        description       | ipCountry | expectedCountry
        "no header"       | null      | null
        "Estonian IP"     | "EE"      | "EE"
        "Finnish IP"      | "FI"      | "FI"
        "unknown IP (XX)" | "XX"      | null
        "Tor exit (T1)"   | "T1"      | null
        "invalid value"   | "YXZ"     | "YXZ"  // app trusts Cloudflare to send valid ISO 3166-1 alpha-2 codes; no origin-level validation
    }

    @Feature("SELF_SERVICE_API")
    def "GET sessions returns correct device info when same user has sessions from multiple devices"() {
        given: "Create two sessions for the same user with different user agents"
        flow.userAgent = WINDOWS_CHROME_USER_AGENT
        flow2.userAgent = ANDROID_CHROME_USER_AGENT
        Response session1 = Steps.authenticateWithIdCardInGovSso(flow)
        Response session2 = Steps.authenticateWithIdCardInGovSso(flow2)

        String session1Id = OpenIdUtils.verifyTokenAndReturnSignedJwtObject(flow, session1.path("id_token").toString()).JWTClaimsSet.getClaim("sid")
        String session2Id = OpenIdUtils.verifyTokenAndReturnSignedJwtObject(flow2, session2.path("id_token").toString()).JWTClaimsSet.getClaim("sid")

        when: "GET session information"
        Response sessionInfo = SessionAdminSteps.getSessions(flow, SUBJECT)

        then: "Each session reflects its own device info"
        assertThat("Desktop user_agent", sessionInfo.path("find { it.session_id == '${session1Id}' }.user_agent"), is(WINDOWS_CHROME_USER_AGENT))
        assertThat("Desktop os", sessionInfo.path("find { it.session_id == '${session1Id}' }.os"), is("Windows"))
        assertThat("Desktop browser", sessionInfo.path("find { it.session_id == '${session1Id}' }.browser"), is("Chrome"))
        assertThat("Mobile user_agent", sessionInfo.path("find { it.session_id == '${session2Id}' }.user_agent"), is(ANDROID_CHROME_USER_AGENT))
        assertThat("Mobile os", sessionInfo.path("find { it.session_id == '${session2Id}' }.os"), is("Android"))
        assertThat("Mobile browser", sessionInfo.path("find { it.session_id == '${session2Id}' }.browser"), is("Chrome Mobile"))
    }


    @Feature("SELF_SERVICE_API")
    def "GET sessions returns valid information after session update"() {
        given: "Create a session"
        Steps.authenticateWithIdCardInGovSso(flow)

        and: "GET session information"
        Response sessionInfo1 = SessionAdminSteps.getSessions(flow, SUBJECT)

        //Sleep for 1 second to avoid session update finishing during the same second the original session was created.
        sleep 1000

        and: "Update session"
        Steps.updateSession(flow)

        when: "GET updated session information"
        Response sessionInfo2 = SessionAdminSteps.getSessions(flow, SUBJECT)

        then: "Session information is updated correctly"
        assertThat("authenticated_at stays the same", sessionInfo2.path("authenticated_at[0]").toString(), is(sessionInfo1.path("authenticated_at[0]").toString()))
        assertThat("services.authenticated_at stays the same", sessionInfo2.path("services.authenticated_at[0][0]") == (sessionInfo1.path("services.authenticated_at[0][0]")))
        assertThat("services.expires_at is updated", sessionInfo2.path("services.expires_at[0][0]") > sessionInfo1.path("services.expires_at[0][0]"))
        assertThat("services.last_updated_at is updated", sessionInfo2.path("services.last_updated_at[0][0]") > sessionInfo1.path("services.last_updated_at[0][0]"))
    }

    @Feature("SELF_SERVICE_API")
    def "GET sessions returns valid information after user logs in to same service twice in the same session"() {
        given: "Create a session"
        Steps.authenticateWithIdCardInGovSso(flow)

        and: "GET session information"
        Response sessionInfo1 = SessionAdminSteps.getSessions(flow, SUBJECT)

        //Sleep for 1 second to avoid session continuation finishing during the same second the original session was created.
        sleep 1000

        and: "Log in to same client"
        Steps.continueWithExistingSession(flow, ClientStore.mockA)

        when: "GET updated session information"
        Response sessionInfo2 = SessionAdminSteps.getSessions(flow, SUBJECT)

        then: "Session information is updated correctly"
        assertThat("Authenticated_at stays the same", sessionInfo2.path("authenticated_at[0]").toString(), is(sessionInfo1.path("authenticated_at[0]").toString()))
        assertThat("Services.authenticated_at is updated", sessionInfo2.path("services.authenticated_at[0][0]") > (sessionInfo1.path("services.authenticated_at[0][0]")))
        assertThat("Services.expires_at is updated", sessionInfo2.path("services.expires_at[0][0]") > sessionInfo1.path("services.expires_at[0][0]"))
        assertThat("Services.last_updated_at is updated", sessionInfo2.path("services.last_updated_at[0][0]") > sessionInfo1.path("services.last_updated_at[0][0]"))
    }

    @Feature("SELF_SERVICE_API")
    def "GET sessions shows the logged out service as expired and keeps the session for the other service"() {
        given: "Create a session in client A and continue it in client B"
        Steps.authenticateWithIdCardInGovSso(flow)
        Response continueSession = Steps.continueWithExistingSession(flow, ClientStore.mockB)
        String idToken = continueSession.path("id_token")

        and: "Logout from client B and continue the session in client A"
        Steps.logout(flow, idToken, ClientStore.mockB.postLogoutRedirectUri, flow.sessionService.fullLogoutContinueSessionUrl)

        // The logout sets the consent expiration of client B to the current time. A service is shown as expired only after that time has passed.
        sleep 1000

        when: "GET session information"
        Response sessionInfo = SessionAdminSteps.getSessions(flow, SUBJECT)
        List<Map> services = sessionInfo.path("services[0]")
        Map serviceA = services.find { it.client_names.et == "Teenusenimi Mock A" }
        Map serviceB = services.find { it.client_names.et == "Teenusenimi Mock B" }
        OffsetDateTime responseTime = OffsetDateTime.parse(sessionInfo.header("Date"), DateTimeFormatter.RFC_1123_DATE_TIME)

        then: "The session is kept with both services"
        assertThat("User has a single session", sessionInfo.path("session_id"), hasSize(1))
        assertThat("Client A is present in session info", serviceA, notNullValue())
        assertThat("Logged out client B is present in session info", serviceB, notNullValue())

        and: "Client B is expired, client A is active"
        assertThat("Client B expires_at is present", serviceB.expires_at, notNullValue())
        assertThat("Client B has expired",
                OffsetDateTime.parse(serviceB.expires_at as String),
                lessThanOrEqualTo(responseTime))
        assertThat("Client B expires_at is not before its authentication",
                OffsetDateTime.parse(serviceB.expires_at as String),
                greaterThanOrEqualTo(OffsetDateTime.parse(serviceB.authenticated_at as String)))
        assertThat("Client A has not expired",
                OffsetDateTime.parse(serviceA.expires_at as String),
                greaterThan(responseTime))
        assertThat("Client B last_updated_at is its authentication time, as it was used for less than the session update interval",
                OffsetDateTime.parse(serviceB.last_updated_at as String),
                is(OffsetDateTime.parse(serviceB.authenticated_at as String)))
        assertThat("Client A last_updated_at is before expires_at",
                OffsetDateTime.parse(serviceA.last_updated_at as String),
                lessThan(OffsetDateTime.parse(serviceA.expires_at as String)))
    }

    @Feature("SELF_SERVICE_API")
    def "GET sessions returns a secured app service without expiry"() {
        given: "Create a secured app session"
        Steps.authenticateWithIdCardInGovSso(flow, ClientStore.mockSecuredApp)

        when: "GET session information"
        Response sessionInfo = SessionAdminSteps.getSessions(flow, SUBJECT)

        then: "The service has no expiry and was last updated at its authentication"
        assertThat("Session has a single service", sessionInfo.path("services[0]"), hasSize(1))
        assertThat("Services.authenticated_at is present", sessionInfo.path("services.authenticated_at[0][0]"), notNullValue())
        assertThat("Services.expires_at is null", sessionInfo.path("services.expires_at[0][0]"), nullValue())
        assertThat("Services.last_updated_at equals services.authenticated_at",
                sessionInfo.path("services.last_updated_at[0][0]"), is(sessionInfo.path("services.authenticated_at[0][0]")))
    }

    @Feature("SELF_SERVICE_API")
    def "DELETE specific session"() {
        given: "Create two separate sessions for same user"
        Response session1 = Steps.authenticateWithIdCardInGovSso(flow)
        Response session2 = Steps.authenticateWithIdCardInGovSso(flow2)

        String idToken1 = session1.path("id_token").toString()
        JWTClaimsSet claims1 = OpenIdUtils.verifyTokenAndReturnSignedJwtObject(flow, idToken1).JWTClaimsSet
        String session1Id = claims1.getClaim("sid")

        String idToken2 = session2.path("id_token").toString()
        JWTClaimsSet claims2 = OpenIdUtils.verifyTokenAndReturnSignedJwtObject(flow2, idToken2).JWTClaimsSet
        String session2Id = [claims2.getClaim("sid")]

        when: "DELETE specific session and request users' sessions information"
        SessionAdminSteps.deleteSession(flow, SUBJECT, session1Id)
        Response sessionInfo = SessionAdminSteps.getSessions(flow, SUBJECT)

        then: "DELETE request is successful and user's other session stays active"
        assertThat("Users' sessions do not include deleted session", sessionInfo.path("session_id"), not(hasItem(session1Id)))
        assertThat("Users' sessions include still active session", sessionInfo.path("session_id").toString(), is(session2Id))
    }

    @Feature("SELF_SERVICE_API")
    def "DELETE all sessions for a specific user"() {
        given: "Create two separate sessions for same user"
        Steps.authenticateWithIdCardInGovSso(flow)
        Steps.authenticateWithIdCardInGovSso(flow2)

        when: "DELETE all sessions for user"
        SessionAdminSteps.deleteSessions(flow, SUBJECT)
        Response sessionInfo = SessionAdminSteps.getSessions(flow, SUBJECT)

        then: "DELETE request is successful and user has no active sessions"
        assertThat("User has no active sessions", sessionInfo.body.asString(), is("[]"))
    }

    @Unroll
    @Feature("SELF_SERVICE_API")
    def "DELETE nonexistent sessions"() {
        when: "DELETE #endpointDescription for user"
        Response sessions = SessionAdminSteps.getSessions(flow, SUBJECT)
        sessionId ? SessionAdminSteps.deleteSession(flow, SUBJECT, sessionId) : SessionAdminSteps.deleteSessions(flow, SUBJECT)

        then: "User has no active sessions and DELETE request is successful"
        assertThat("User has no active sessions", sessions.body.asString(), is("[]"))

        where:
        sessionId             | endpointDescription
        null                  | "all sessions"
        NONVALID_SESSION_UUID | "specific session"
    }

    @Unroll
    @Feature("SELF_SERVICE_API")
    def "Unsupported request type: #requestType for specific session endpoint returns error"() {
        when: "Request session endpoint with unsupported request type"
        String path = "/${SUBJECT}/${NONVALID_SESSION_UUID}"
        Response response = SessionAdminSteps.requestWithType(flow, requestType, flow.sessionService.baseSessionsUrl + path)

        then: "Request type: #requestType is unsuccessful and correct error information is returned"
        ErrorValidator.validate(response, ErrorMessage.TECHNICAL_GENERAL, flow.sessionService.sessionsUrl + path)

        where:
        requestType | _
        "POST"      | _
        "PATCH"     | _
        "PUT"       | _
        "GET"       | _
    }

    @Unroll
    @Feature("SELF_SERVICE_API")
    def "Unsupported request type: #requestType for subject endpoint returns error"() {
        when: "Request sessions endpoint with unsupported request type"
        Response sessions = SessionAdminSteps.requestWithType(flow, requestType, flow.sessionService.baseSessionsUrl + "/${SUBJECT}")

        then: "Request type: #requestType is unsuccessful and correct error information is returned"
        ErrorValidator.validate(sessions, ErrorMessage.TECHNICAL_GENERAL, flow.sessionService.sessionsUrl + "/${SUBJECT}")

        where:
        requestType | _
        "POST"      | _
        "PATCH"     | _
        "PUT"       | _
    }

    @Feature("SELF_SERVICE_API")
    def "#endpoint.method #endpoint.url with #credentials.description is unauthorized"() {
        when: "Request session service admin endpoint"
        Response response = Requests.requestWithType(endpoint.method, endpoint.url, credentials.headers)

        then: "Request is rejected"
        assertThat("Correct status code", response.statusCode(), is(401))
        assertThat("Correct WWW-Authenticate header", response.header("WWW-Authenticate"), is("Bearer"))
        assertThat("No cookies are set", response.cookies(), anEmptyMap())

        where:
        [endpoint, credentials] << [
                [[method: "GET", url: "${SESSION_SERVICE.baseSessionsUrl}/${SUBJECT}"],
                 [method: "DELETE", url: "${SESSION_SERVICE.baseSessionsUrl}/${SUBJECT}"],
                 [method: "DELETE", url: "${SESSION_SERVICE.baseSessionsUrl}/${SUBJECT}/${NONVALID_SESSION_UUID}"]],
                INVALID_CREDENTIALS
        ].combinations()
    }

    @Feature("SELF_SERVICE_API")
    @Tag("not-aws")
    def "POST token refresh with #credentials.description is unauthorized"() {
        when: "Request session service token refresh hook endpoint"
        Response response = Requests.requestWithType("POST", SESSION_SERVICE.tokenRefreshUrl, credentials.headers)

        then: "Request is rejected"
        assertThat("Correct status code", response.statusCode(), is(401))
        assertThat("Correct WWW-Authenticate header", response.header("WWW-Authenticate"), is("Bearer"))
        assertThat("No cookies are set", response.cookies(), anEmptyMap())

        where:
        credentials << INVALID_CREDENTIALS
    }

    private static final List<Map> INVALID_CREDENTIALS = [
            [description: "no API key", headers: [:]],
            [description: "untrusted API key", headers: [Authorization: "Bearer untrusted-api-key"]],
            [description: "API key without Bearer scheme", headers: [Authorization: SESSION_SERVICE.apiKey]],
            [description: "API key with Basic scheme", headers: [Authorization: "Basic " + SESSION_SERVICE.apiKey]]]

    @Feature("SELF_SERVICE_API")
    def "DELETE sessions without API key does not end the session"() {
        given: "Create a session"
        Steps.authenticateWithIdCardInGovSso(flow)

        when: "DELETE all sessions for user without API key"
        Response delete = Requests.deleteRequest(flow.sessionService.baseSessionsUrl + "/${SUBJECT}")
        Response sessionInfo = SessionAdminSteps.getSessions(flow, SUBJECT)

        then: "DELETE request is rejected and the session stays active"
        assertThat("Correct status code", delete.statusCode(), is(401))
        assertThat("User has a single session", sessionInfo.path("session_id"), hasSize(1))
    }

    @Feature("SELF_SERVICE_API")
    @Tag("not-aws")
    def "Session service admin endpoint #path is not reachable through InProxy"() {
        when: "Request admin endpoint through InProxy with a valid API key"
        HttpResponse<String> response = SessionAdminSteps.rawPathRequestWithApiKey(flow, "GET", INPROXY_SERVICE.fullBaseUrl + path)

        then:
        assertThat("Correct HTTP status code", response.statusCode(), is(404))

        where:
        path << ["/admin",
                 "/admin/sessions/${SUBJECT}",
                 "/admin/token-refresh",
                 "//admin/sessions/${SUBJECT}",
                 "/admin;x/sessions/${SUBJECT}",
                 "/%61dmin/sessions/${SUBJECT}"]
    }

    @Issue("AUT-3483")
    @Feature("SELF_SERVICE_API")
    def "Sessions can not be read or ended through InProxy with #description"() {
        expect:
        verifySessionNotReadOrEndedThroughInProxy(path, CLIENT_ERROR, CLIENT_ERROR)

        where:
        description                 | path
        "current directory segment" | "/./admin/sessions/${SUBJECT}"
        "parent directory segment"  | "/login/../admin/sessions/${SUBJECT}"
    }

    @Issue("AUT-3483")
    @Feature("SELF_SERVICE_API")
    @Tag("not-aws")
    def "InProxy rejects reading and ending sessions with #description"() {
        expect:
        verifySessionNotReadOrEndedThroughInProxy(path, is(404), is(403))

        where:
        description             | path
        "admin path"            | "/admin/sessions/${SUBJECT}"
        "leading empty segment" | "//admin/sessions/${SUBJECT}"
    }

    private void verifySessionNotReadOrEndedThroughInProxy(String path, Matcher<Integer> getStatus, Matcher<Integer> deleteStatus) {
        // Create a session
        Response session = Steps.authenticateWithIdCardInGovSso(flow)
        String sessionId = OpenIdUtils.verifyTokenAndReturnSignedJwtObject(flow, session.path("id_token").toString()).JWTClaimsSet.getClaim("sid")

        // GET and DELETE sessions through InProxy with a valid API key
        HttpResponse<String> get = SessionAdminSteps.rawPathRequestWithApiKey(flow, "GET", INPROXY_SERVICE.fullBaseUrl + path)
        HttpResponse<String> delete = SessionAdminSteps.rawPathRequestWithApiKey(flow, "DELETE", INPROXY_SERVICE.fullBaseUrl + path)
        Response sessionInfo = SessionAdminSteps.getSessions(flow, SUBJECT)

        // Session information is not returned and the session stays active
        assertThat("Correct GET status code", get.statusCode(), getStatus)
        assertThat("Session information is not returned", get.body(), not(containsString(sessionId)))
        assertThat("Correct DELETE status code", delete.statusCode(), deleteStatus)
        assertThat("Session stays active", sessionInfo.path("session_id"), hasItem(sessionId))
    }
}
