package ee.ria.govsso

import ee.ria.govsso.configuration.ConfigHolder
import ee.ria.govsso.model.Client
import ee.ria.govsso.model.Institution
import io.qameta.allure.Step
import io.restassured.response.Response
import org.apache.http.HttpStatus

import static org.hamcrest.MatcherAssert.assertThat
import static org.hamcrest.Matchers.is

class AdminSteps {

    @Step("Authenticate as admin")
    static void login(Flow flow) {
        // Any unauthenticated response carries the XSRF cookie that the login request must echo.
        Response whoAmI = Requests.followRedirect(flow, flow.adminService.fullBaseUrl + "/whoami")
        flow.adminService.xsrfToken = whoAmI.getCookie(AdminRequests.XSRF_COOKIE)
        Map credentials = [username: flow.adminService.username, password: flow.adminService.password]
        Response loginResponse = AdminRequests.postRequest(flow, flow.adminService.fullBaseUrl + "/login", credentials)
        assertThat("Correct HTTP status code", loginResponse.statusCode, is(HttpStatus.SC_OK))
        assertThat("No error alerts", loginResponse.jsonPath().get("error"), is(null))
    }

    @Step("Get all institutions")
    static List<Institution> getAllInstitutions(Flow flow) {
        Response response = AdminRequests.getRequest(flow, flow.adminService.fullBaseUrl + "/institutions")
        assertThat("Correct HTTP status code", response.statusCode, is(HttpStatus.SC_OK))
        return response.jsonPath().getList("\$", Institution)
    }

    @Step("Create institution")
    static Response createInstitution(Flow flow, Institution institution) {
        AdminRequests.postRequest(flow, flow.adminService.fullBaseUrl + "/institutions", institution)
                .then()
                .statusCode(HttpStatus.SC_OK)
                .extract()
                .response()
    }

    @Step("Update institution")
    static Response updateInstitution(Flow flow, Institution institution) {
        AdminRequests.putRequest(flow, flow.adminService.fullBaseUrl + "/institutions/${institution.registryCode}", institution)
                .then()
                .statusCode(HttpStatus.SC_OK)
                .extract()
                .response()
    }

    @Step("Get all clients")
    static List<Client> getAllClients(Flow flow) {
        Response response = AdminRequests.getRequest(flow, flow.adminService.fullBaseUrl + "/clients")
        assertThat("Correct HTTP status code", response.statusCode, is(HttpStatus.SC_OK))
        return response.jsonPath().getList("\$", Client)
    }

    @Step("Create client")
    static Response createClient(Flow flow, Client client) {
        AdminRequests.postRequest(flow,
                flow.adminService.fullBaseUrl + "/institutions/${client.institutionMetainfo.registryCode}/clients", client)
                .then()
                .statusCode(HttpStatus.SC_OK)
                .extract()
                .response()
    }

    @Step("Update client")
    static Response updateClient(Flow flow, Client client) {
        AdminRequests.putRequest(flow,
                flow.adminService.fullBaseUrl + "/institutions/${client.institutionMetainfo.registryCode}/clients/${client.clientId}", client)
                .then()
                .statusCode(HttpStatus.SC_OK)
                .extract()
                .response()
    }

    @Step("Set client secret")
    static Response setClientSecret(Flow flow, String clientId, String secret = ConfigHolder.testConf.clientDefaultSecret()) {
        HydraAdminRequests.patchClientSecret(flow, clientId, secret)
                .then()
                .statusCode(HttpStatus.SC_OK)
                .extract()
                .response()
    }
}
