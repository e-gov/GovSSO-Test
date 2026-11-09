package ee.ria.govsso

import io.qameta.allure.Step
import io.restassured.http.ContentType
import io.restassured.response.Response

import static io.restassured.RestAssured.given

class AdminRequests {

    static final String XSRF_COOKIE = "__Host-XSRF-TOKEN"
    static final String XSRF_HEADER = "X-XSRF-TOKEN"

    @Step("Admin get request")
    static Response getRequest(Flow flow, String location) {
        return given()
                .filter(flow.cookieFilter)
                .cookie(XSRF_COOKIE, flow.adminService.xsrfToken)
                .header(XSRF_HEADER, flow.adminService.xsrfToken)
                .urlEncodingEnabled(true)
                .get(location)
    }

    @Step("Admin post request with body")
    static Response postRequest(Flow flow, String location, Object body) {
        return given()
                .filter(flow.cookieFilter)
                .cookie(XSRF_COOKIE, flow.adminService.xsrfToken)
                .header(XSRF_HEADER, flow.adminService.xsrfToken)
                .contentType(ContentType.JSON)
                .body(body)
                .urlEncodingEnabled(true)
                .post(location)
    }

    @Step("Admin put request with body")
    static Response putRequest(Flow flow, String location, Object body) {
        return given()
                .filter(flow.cookieFilter)
                .cookie(XSRF_COOKIE, flow.adminService.xsrfToken)
                .header(XSRF_HEADER, flow.adminService.xsrfToken)
                .contentType(ContentType.JSON)
                .body(body)
                .urlEncodingEnabled(true)
                .put(location)
    }

    @Step("Admin delete request")
    static Response deleteRequest(Flow flow, String location) {
        return given()
                .filter(flow.cookieFilter)
                .cookie(XSRF_COOKIE, flow.adminService.xsrfToken)
                .header(XSRF_HEADER, flow.adminService.xsrfToken)
                .urlEncodingEnabled(true)
                .delete(location)
    }
}
