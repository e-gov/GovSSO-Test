package ee.ria.govsso

import ee.ria.govsso.clientimport.ClientImportMode
import ee.ria.govsso.clientimport.ClientImporter
import ee.ria.govsso.configuration.ConfigHolder
import ee.ria.govsso.configuration.TestConf
import io.qameta.allure.Allure
import io.qameta.allure.AllureLifecycle
import io.qameta.allure.model.Status
import io.qameta.allure.model.TestResult
import io.qameta.allure.restassured.AllureRestAssured
import io.qameta.allure.util.ResultsUtils
import io.restassured.RestAssured
import io.restassured.filter.log.RequestLoggingFilter
import io.restassured.filter.log.ResponseLoggingFilter

class BeforeAll {

    TestConf conf = ConfigHolder.getTestConf()

    BeforeAll() {
        // Rest Assured settings
        // Log all requests and responses in allure report
        RestAssured.filters(new AllureRestAssured())
        // Relax validation
        RestAssured.useRelaxedHTTPSValidation()
        // Log requests and responses to console for debugging
        // Enabled when toggled in conf. If not configured, enabled when not running in docker (i.e. running locally).
        if (conf.restAssuredConsoleLogging() != null ? conf.restAssuredConsoleLogging() : Utils.isLocal()) {
            RestAssured.filters(new RequestLoggingFilter(), new ResponseLoggingFilter())
        }

        // Set off in conf for partial local runs; ClientImportRunner imports on demand
        // Runs before any test, so it gets its own entry in the allure report
        allureTestCase("Mock client import") {
            ClientImportMode mode = conf.clientImport()
            if (mode == ClientImportMode.OFF) {
                Allure.lifecycle.updateTestCase { it.setStatus(Status.SKIPPED) }
            }
            ClientImporter.importClients(mode)
        }
    }

    private static void allureTestCase(String name, Closure action) {
        AllureLifecycle lifecycle = Allure.getLifecycle()
        String uuid = UUID.randomUUID().toString()
        lifecycle.scheduleTestCase(new TestResult().setUuid(uuid).setName(name).setHistoryId(ResultsUtils.md5(name))
                .setLabels([ResultsUtils.createSuiteLabel(name)]).setStatus(Status.PASSED))
        lifecycle.startTestCase(uuid)
        try {
            action()
        } catch (Throwable e) {
            lifecycle.updateTestCase(uuid) {
                it.setStatus(Status.BROKEN).setStatusDetails(ResultsUtils.getStatusDetails(e).orElse(null))
            }
            throw e
        } finally {
            lifecycle.stopTestCase(uuid)
            lifecycle.writeTestCase(uuid)
        }
    }
}
