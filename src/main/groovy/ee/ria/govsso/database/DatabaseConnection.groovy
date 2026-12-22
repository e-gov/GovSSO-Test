package ee.ria.govsso.database

import ee.ria.govsso.Flow
import groovy.sql.Sql

class DatabaseConnection {

    // Lets setup code skip database cleanup where no database is configured; the "database" tag only excludes tests.
    static boolean isConfigured(Flow flow) {
        flow.ssoOidcDatabase.protocol && flow.ssoOidcDatabase.host
    }

    static Sql getSql(Flow flow) {
        String url = flow.ssoOidcDatabase.fullSsoOidcDatabaseUrl
        String username = flow.ssoOidcDatabase.username
        String password = flow.ssoOidcDatabase.password
        String driver = "org.postgresql.Driver"
        return Sql.newInstance(url, username, password, driver)
    }
}