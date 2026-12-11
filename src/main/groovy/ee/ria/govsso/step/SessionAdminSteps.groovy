package ee.ria.govsso.step

import ee.ria.govsso.Flow
import ee.ria.govsso.Requests
import io.qameta.allure.Step
import io.restassured.response.Response
import org.apache.http.HttpStatus

import java.net.http.HttpResponse

class SessionAdminSteps {

    private static Map<String, String> apiKeyHeader(Flow flow) {
        return [Authorization: "Bearer " + flow.sessionService.apiKey]
    }

    static Response tryGetSessions(Flow flow, String subject) {
        return Requests.requestWithType("GET", flow.sessionService.baseSessionsUrl + "/" + subject, apiKeyHeader(flow))
    }

    @Step("Get sessions of {1}")
    static Response getSessions(Flow flow, String subject) {
        Response response = tryGetSessions(flow, subject)
        response.then().statusCode(HttpStatus.SC_OK)
        return response
    }

    static Response tryDeleteSessions(Flow flow, String subject) {
        return Requests.requestWithType("DELETE", flow.sessionService.baseSessionsUrl + "/" + subject, apiKeyHeader(flow))
    }

    @Step("Delete sessions of {1}")
    static Response deleteSessions(Flow flow, String subject) {
        Response response = tryDeleteSessions(flow, subject)
        response.then().statusCode(HttpStatus.SC_OK)
        return response
    }

    static Response tryDeleteSession(Flow flow, String subject, String sessionId) {
        return Requests.requestWithType("DELETE", flow.sessionService.baseSessionsUrl + "/" + subject + "/" + sessionId, apiKeyHeader(flow))
    }

    @Step("Delete session {2} of {1}")
    static Response deleteSession(Flow flow, String subject, String sessionId) {
        Response response = tryDeleteSession(flow, subject, sessionId)
        response.then().statusCode(HttpStatus.SC_OK)
        return response
    }

    @Step("{1} request with API key")
    static Response requestWithType(Flow flow, String requestType, String location) {
        return Requests.requestWithType(requestType, location, apiKeyHeader(flow))
    }

    @Step("{1} request with unmodified URL path and API key")
    static HttpResponse<String> rawPathRequestWithApiKey(Flow flow, String requestType, String location) {
        return Requests.rawPathRequest(requestType, location, apiKeyHeader(flow))
    }
}
