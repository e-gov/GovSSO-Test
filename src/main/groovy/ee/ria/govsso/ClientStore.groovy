package ee.ria.govsso

import com.fasterxml.jackson.databind.ObjectMapper
import ee.ria.govsso.configuration.ConfigHolder
import ee.ria.govsso.model.Client
import ee.ria.govsso.model.Institution

class ClientStore {

    static final String MOCK_SETUP_RESOURCE = "/admin-setup"

    @Lazy
    static Client mockA = readMockClientJson("client-mock-a")

    @Lazy
    static Client mockB = readMockClientJson("client-mock-b")

    @Lazy
    static Client mockNoConsent = readMockClientJson("client-mock-no-consent")

    @Lazy
    static Client mockSecretPost = readMockClientJson("client-mock-secret-post")

    @Lazy
    static Client mockSecuredApp = readMockClientJson("client-mock-secured-app")

    @Lazy
    static Client mockMinHandoverWindow = readMockClientJson("client-mock-min-handover-window")

    @Lazy
    static Client mockHandoverDisabled = readMockClientJson("client-mock-handover-disabled")

    @Lazy
    static Client mockAcrLow = readMockClientJson("client-mock-acr-low")

    @Lazy
    static Client mockAcrSubstantial = readMockClientJson("client-mock-acr-substantial")

    @Lazy
    static Client mockAcrHigh = readMockClientJson("client-mock-acr-high")

    static List<Client> mockClients() {
        [mockA, mockB, mockNoConsent, mockSecretPost, mockSecuredApp, mockMinHandoverWindow, mockHandoverDisabled,
         mockAcrLow, mockAcrSubstantial, mockAcrHigh]
    }

    static List<Institution> mockInstitutions() {
        ["institution-mock"].collect { readMockSetupJson(it, Institution) }
    }

    // Mock clients have no secret in their file; all of them share the configured one
    static Client readMockClientJson(String fileName) {
        Client client = readMockSetupJson(fileName, Client)
        client.secret = ConfigHolder.testConf.clientDefaultSecret()
        return client
    }

    static <T> T readMockSetupJson(String fileName, Class<T> type) {
        String resource = "${MOCK_SETUP_RESOURCE}/${fileName}.json"
        InputStream stream = ClientStore.getResourceAsStream(resource)
        if (stream == null) {
            throw new IllegalStateException("Mock setup file not found on classpath: ${resource}")
        }
        return stream.withCloseable { new ObjectMapper().readValue(it, type) }
    }
}
