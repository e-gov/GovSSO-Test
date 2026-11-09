package ee.ria.govsso

import io.qameta.allure.Step
import io.restassured.http.ContentType
import io.restassured.response.Response

import static io.restassured.RestAssured.given

class HydraAdminRequests {

    @Step("Patch client secret in Hydra")
    static Response patchClientSecret(Flow flow, String clientId, String secret) {
        List<Map> patch = [[op: "replace", path: "/client_secret", value: secret]]
        return given()
                .contentType(ContentType.JSON)
                .body(patch)
                .urlEncodingEnabled(true)
                .patch("${flow.ssoOidcService.fullAdminUrl}/admin/clients/${clientId}")
    }
}
