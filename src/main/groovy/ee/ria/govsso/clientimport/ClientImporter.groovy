package ee.ria.govsso.clientimport

import ee.ria.govsso.AdminSteps
import ee.ria.govsso.ClientStore
import ee.ria.govsso.Flow
import ee.ria.govsso.configuration.ConfigHolder
import ee.ria.govsso.model.Client
import ee.ria.govsso.model.Institution
import io.qameta.allure.Step
import io.restassured.filter.cookie.CookieFilter
import org.slf4j.Logger
import org.slf4j.LoggerFactory

class ClientImporter {

    private static final Logger log = LoggerFactory.getLogger(ClientImporter)

    static void importClients(ClientImportMode mode) {
        if (mode == ClientImportMode.OFF) {
            log.info("Mock client import is off")
            return
        }

        Map<String, Institution> institutions = ClientStore.mockInstitutions().collectEntries { [it.registryCode, it] }
        List<Client> clients = ClientStore.mockClients()
        clients.each { client ->
            if (institutions[client.institutionMetainfo.registryCode] == null) {
                throw new IllegalStateException("No mock institution file for registry code " +
                        "${client.institutionMetainfo.registryCode} of client ${client.clientId}")
            }
        }

        Flow flow = new Flow()
        flow.cookieFilter = new CookieFilter()
        AdminSteps.login(flow)

        Map<String, Institution> existingInstitutions = AdminSteps.getAllInstitutions(flow)
                .collectEntries { [it.registryCode, it] }
        institutions.values().each { institution ->
            try {
                Institution existing = existingInstitutions[institution.registryCode]
                if (existing == null) {
                    AdminSteps.createInstitution(flow, institution)
                    log.info("Mock institution ${institution.registryCode} created")
                } else if (mode == ClientImportMode.ADD_AND_UPDATE) {
                    institution.id = existing.id
                    AdminSteps.updateInstitution(flow, institution)
                    log.info("Mock institution ${institution.registryCode} updated")
                } else {
                    log.info("Mock institution ${institution.registryCode} exists, skipped")
                }
            } catch (Exception | AssertionError e) {
                throw new IllegalStateException(
                        "Importing mock institution ${institution.registryCode} failed: ${e.message ?: e.class.simpleName}", e)
            }
        }

        boolean clientsChanged = false
        Map<String, Client> existingClients = AdminSteps.getAllClients(flow).collectEntries { [it.clientId, it] }
        clients.each { client ->
            try {
                Client existing = existingClients[client.clientId]
                if (existing == null) {
                    createClient(flow, client)
                    clientsChanged = true
                    log.info("Mock client ${client.clientId} created")
                } else if (mode == ClientImportMode.ADD_AND_UPDATE) {
                    // Without the id the admin service inserts a new row and rejects it as an existing client
                    client.id = existing.id
                    updateClient(flow, client)
                    clientsChanged = true
                    log.info("Mock client ${client.clientId} updated")
                } else {
                    log.info("Mock client ${client.clientId} exists, skipped")
                }
            } catch (Exception | AssertionError e) {
                throw new IllegalStateException(
                        "Importing mock client ${client.clientId} failed: ${e.message ?: e.class.simpleName}", e)
            }
        }

        int waitSeconds = ConfigHolder.testConf.clientImportWaitSeconds()
        if (clientsChanged && waitSeconds > 0) {
            waitForInProxyRefresh(waitSeconds)
        }
    }

    @Step("Create mock client {1.clientId}")
    private static void createClient(Flow flow, Client client) {
        AdminSteps.createClient(flow, client)
        AdminSteps.setClientSecret(flow, client.clientId)
    }

    @Step("Update mock client {1.clientId}")
    private static void updateClient(Flow flow, Client client) {
        AdminSteps.updateClient(flow, client)
        AdminSteps.setClientSecret(flow, client.clientId)
    }

    // InProxy serves the old token request IP whitelist until its next periodic refresh
    @Step("Wait {0} s for InProxy refresh")
    private static void waitForInProxyRefresh(int seconds) {
        log.info("Waiting ${seconds} s for InProxy refresh")
        sleep(seconds * 1000L)
    }
}
