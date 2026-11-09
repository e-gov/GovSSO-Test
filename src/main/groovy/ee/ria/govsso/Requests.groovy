package ee.ria.govsso

import ee.ria.govsso.configuration.ConfigHolder
import ee.ria.govsso.model.Client
import io.qameta.allure.Step
import io.restassured.http.ContentType
import io.restassured.path.json.JsonPath
import io.restassured.response.Response

import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.TrustManager
import javax.net.ssl.X509ExtendedTrustManager
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.cert.X509Certificate

import static io.restassured.RestAssured.given

class Requests {

    // Sends flow.userAgent if the test sets it (used by self-service API tests to set device info).
    // If not set, no header is added and Apache HttpClient's default is sent (e.g. "Apache-HttpClient/4.5.13 (Java/21)").
    private static Map<String, String> userAgentHeader(Flow flow) {
        return flow.userAgent ? ["User-Agent": flow.userAgent] : [:]
    }

    @Step("Follow redirect request")
    static Response followRedirect(Flow flow, String location) {
        def request = given()
                .urlEncodingEnabled(false)
                .filter(flow.cookieFilter)
                .log().cookies()
                .redirects().follow(false)
                .headers(userAgentHeader(flow))
        if (flow.ipCountry) request = request.header("CF-IPCountry", flow.ipCountry)
        return request.get(location)
    }

    @Step("Follow redirect request with origin")
    static Response followRedirectWithOrigin(Flow flow, String location, String origin) {
        return given()
                .urlEncodingEnabled(false)
                .filter(flow.cookieFilter)
                .header("Origin", origin)
                .headers(userAgentHeader(flow))
                .log().cookies()
                .redirects().follow(false)
                .get(location)
    }

    @Step("Follow redirect request with additional query params")
    static Response followRedirectWithParams(Flow flow, String location, Map queryParams) {
        return given()
                .urlEncodingEnabled(false)
                .filter(flow.cookieFilter)
                .queryParams(queryParams)
                .log().cookies()
                .redirects().follow(false)
                .get(location)
    }

    @Step("Follow redirect with cookies")
    static Response followRedirectWithCookies(Flow flow, String location, Map myCookies) {
        return given()
                .urlEncodingEnabled(false)
                .filter(flow.cookieFilter)
                .cookies(myCookies)
                .log().cookies()
                .redirects().follow(false)
                .get(location)
    }

    @Step("Simple get request")
    static Response getRequest(String location) {
        return given()
                .urlEncodingEnabled(false)
                .log().cookies()
                .redirects().follow(false)
                .get(location)
    }

    @Step("Simple delete request")
    static Response deleteRequest(String location) {
        return given()
                .urlEncodingEnabled(false)
                .log().cookies()
                .redirects().follow(false)
                .delete(location)
    }

    @Step("Simple {0} request")
    static Response requestWithType(String requestType, String location, Map headers = [:]) {
        return given()
                .urlEncodingEnabled(true)
                .headers(headers)
                .log().cookies()
                .redirects().follow(false)
                .request(requestType, location)
    }

    // Rest Assured collapses "//" in the URL path, so such paths are sent with a client that keeps them as is.
    @Step("{0} request with unmodified URL path")
    static HttpResponse<String> rawPathRequest(String requestType, String location, Map<String, String> headers = [:]) {
        SSLContext sslContext = SSLContext.getInstance("TLS")
        sslContext.init(null, [new TrustAllManager()] as TrustManager[], null)
        HttpClient client = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .sslContext(sslContext)
                .build()
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(location))
                .method(requestType, HttpRequest.BodyPublishers.noBody())
        headers.each { name, value -> request.header(name, value) }
        try {
            return client.send(request.build(), HttpResponse.BodyHandlers.ofString())
        } finally {
            client.close()
        }
    }

    @Step("Login service get request with session id")
    static Response getRequestWithSessionId(Flow flow, String location) {
        return given()
                .urlEncodingEnabled(true)
                .filter(flow.cookieFilter)
                .cookie("__Host-SESSION", flow.taraService.sessionId)
                .log().cookies()
                .redirects().follow(false)
                .get(location)
    }

    @Step("Get request with cookies and params")
    static Response getRequestWithCookiesAndParams(Flow flow, String url, Map cookies, Map queryParams) {
        return given()
                .urlEncodingEnabled(true)
                .filter(flow.cookieFilter)
                .cookies(cookies)
                .queryParams(queryParams)
                .log().cookies()
                .redirects().follow(false)
                .get(url)
    }

    @Step("Get request with cookies and params")
    static Response getRequestWithParamsAndOrigin(Flow flow,
                                                  String url,
                                                  Map queryParams,
                                                  String origin) {
        return given()
                .urlEncodingEnabled(true)
                .filter(flow.cookieFilter)
                .queryParams(queryParams)
                .header("Origin", origin)
                .headers(userAgentHeader(flow))
                .log().cookies()
                .redirects().follow(false)
                .get(url)
    }


    @Step("Get request with params")
    static Response getRequestWithParams(Flow flow, String url, Map queryParams) {
        return given()
                .urlEncodingEnabled(true)
                .filter(flow.cookieFilter)
                .queryParams(queryParams)
                .log().cookies()
                .redirects().follow(false)
                .get(url)
    }

    @Step("Get request with headers and params")
    static Response getRequestWithHeadersAndParams(Flow flow, String url, Map headers, Map queryParams) {
        return given()
                .urlEncodingEnabled(true)
                .filter(flow.cookieFilter)
                .queryParams(queryParams)
                .headers(headers)
                .log().cookies()
                .redirects().follow(false)
                .get(url)
    }

    @Step("Post request with cookies, params and origin header")
    static Response postRequestWithParamsAndOrigin(Flow flow, String url, Map formParams, String origin) {
        // Rest-Assured filters out form params with null value, but Allure is not able to handle them.
        formParams.removeAll { key, value -> value == null }
        return given()
                .urlEncodingEnabled(true)
                .filter(flow.cookieFilter)
                .formParams(formParams)
                .header("Origin", origin)
                .headers(userAgentHeader(flow))
                .log().cookies()
                .post(url)
    }

    @Step("Post request with cookies and params")
    static Response postRequestWithCookiesAndParams(Flow flow, String url, Map cookies, Map formParams) {
        // Rest-Assured filters out form params with null value, but Allure is not able to handle them.
        formParams.removeAll { key, value -> value == null }
        return given()
                .urlEncodingEnabled(true)
                .filter(flow.cookieFilter)
                .cookies(cookies)
                .formParams(formParams)
                .log().cookies()
                .post(url)
    }

    @Step("Post request with params")
    static Response postRequestWithParams(Flow flow, String url, Map formParams) {
        // Rest-Assured filters out form params with null value, but Allure is not able to handle them.
        formParams.removeAll { key, value -> value == null }
        def request = given()
                .urlEncodingEnabled(true)
                .filter(flow.cookieFilter)
                .formParams(formParams)
                .headers(userAgentHeader(flow))
                .log().cookies()
        if (flow.ipCountry) request = request.header("CF-IPCountry", flow.ipCountry)
        return request.post(url)
    }

    @Step("Post request with cookies")
    static Response postRequest(Flow flow, String url) {
        return given()
                .urlEncodingEnabled(true)
                .filter(flow.cookieFilter)
                .log().cookies()
                .redirects().follow(false)
                .post(url)
    }

    @Step("Download openid service configuration")
    static JsonPath getOpenidConfiguration(String url) {
        return given()
                .get(url)
                .then()
                .statusCode(200)
                .extract().body().jsonPath()
    }

    @Step("Download openid service JWKS")
    static InputStream getOpenidJwks(String url) {
        return given()
                .get(url)
                .then()
                .statusCode(200)
                .extract().body().asInputStream()
    }

    @Step("Get token with defaults")
    static Response webTokenBasicRequest(Flow flow,
                                         String authorizationCode,
                                         Client client = ClientStore.mockA) {
        return given()
                .urlEncodingEnabled(true)
                .params([grant_type  : "authorization_code",
                         code        : authorizationCode,
                         redirect_uri: client.redirectUri])
                .auth().preemptive().basic(client.clientId, client.secret)
                .post(flow.openIdServiceConfiguration.getString("token_endpoint"))
    }

    @Step("Get token client_secret_post")
    static Response webTokenPostRequest(Flow flow,
                                        String authorizationCode,
                                        Client client = ClientStore.mockSecretPost) {
        return given()
                .params([grant_type   : "authorization_code",
                         redirect_uri : client.redirectUri,
                         code         : authorizationCode,
                         client_id    : client.clientId,
                         client_secret: client.secret])
                .urlEncodingEnabled(true)
                .post(flow.openIdServiceConfiguration.getString("token_endpoint"))
    }

    @Step("Post token request")
    static Response tokenRequest(Flow flow, Map params, Client client = ClientStore.mockA) {
        return given()
                .urlEncodingEnabled(true)
                // Rest-Assured filters out form params with null value, but Allure is not able to handle them.
                .formParams(params.findAll { it.value != null })
                .auth().preemptive().basic(client.clientId, client.secret)
                .post(flow.openIdServiceConfiguration.getString("token_endpoint"))
    }

    @Step("Get session update response with client_secret_post")
    static Response getSessionUpdateWebTokenWithClientSecretPost(Flow flow, String refreshToken, Client client = ClientStore.mockSecretPost) {
        return given()
                .urlEncodingEnabled(true)
                .formParams([grant_type   : "refresh_token",
                             refresh_token: refreshToken,
                             client_id    : client.clientId,
                             client_secret: client.secret])
                .post(flow.openIdServiceConfiguration.getString("token_endpoint"))
    }

    @Step("Submit device link to device-link mock")
    static Response postDeviceLinkToMock(Map body) {
        return given()
                .contentType(ContentType.JSON)
                .body(body)
                .urlEncodingEnabled(true)
                .post(ConfigHolder.testConf.deviceLinkMockUrl())
    }

    // Same as Rest Assured relaxed HTTPS validation: no certificate chain or hostname checks.
    private static class TrustAllManager extends X509ExtendedTrustManager {
        void checkClientTrusted(X509Certificate[] chain, String authType) {}

        void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) {}

        void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) {}

        void checkServerTrusted(X509Certificate[] chain, String authType) {}

        void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) {}

        void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) {}

        X509Certificate[] getAcceptedIssuers() { [] as X509Certificate[] }
    }
}
