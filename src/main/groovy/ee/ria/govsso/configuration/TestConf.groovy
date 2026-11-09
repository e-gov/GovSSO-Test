package ee.ria.govsso.configuration

import ee.ria.govsso.clientimport.ClientImportMode
import ee.ria.govsso.clientimport.ClientImportModeConverter
import org.aeonbits.owner.Config
import org.aeonbits.owner.Config.ConverterClass
import org.aeonbits.owner.Config.DefaultValue
import org.aeonbits.owner.Config.Key

interface TestConf extends Config {
    @Key("restAssured.consoleLogging")
    Boolean restAssuredConsoleLogging()

    String deviceLinkMockUrl()

    @Key("clientImport")
    @DefaultValue("add_missing")
    @ConverterClass(ClientImportModeConverter)
    ClientImportMode clientImport()

    @Key("clientImportWaitSeconds")
    @DefaultValue("12")
    Integer clientImportWaitSeconds()

    @Key("clientDefaultSecret")
    String clientDefaultSecret()

    String expiredJwt()
}
