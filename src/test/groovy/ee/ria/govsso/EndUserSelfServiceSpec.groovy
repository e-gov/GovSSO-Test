package ee.ria.govsso

import io.qameta.allure.Feature
import io.restassured.filter.cookie.CookieFilter
import io.restassured.response.Response

import static ee.ria.govsso.util.ServiceUrls.ENDUSERSELFSERVICE
import static org.hamcrest.MatcherAssert.assertThat
import static org.hamcrest.Matchers.is

class EndUserSelfServiceSpec extends GovSsoSpecification {

    def setup() {
        flow.cookieFilter = new CookieFilter()
    }

    @Feature("SELF_SERVICE")
    def "Self service page request with more than 10 languages in Accept-Language header"() {
        when:
        Map headers = ["Accept-Language": Utils.ACCEPT_LANGUAGE_11_LOCALES]
        Response response = Requests.getRequestWithHeadersAndParams(flow, ENDUSERSELFSERVICE.fullBaseUrl, headers, [:])

        then:
        assertThat("Correct HTTP status code", response.statusCode, is(200))
    }
}
