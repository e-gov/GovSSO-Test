package ee.ria.govsso.model

import com.fasterxml.jackson.annotation.JsonIgnore
import com.fasterxml.jackson.annotation.JsonIgnoreProperties
import com.fasterxml.jackson.annotation.JsonInclude
import com.fasterxml.jackson.annotation.JsonProperty
import groovy.transform.Canonical
import groovy.transform.EqualsAndHashCode

@EqualsAndHashCode(excludes = ['id', 'createdAt', 'updatedAt'])
@JsonInclude(JsonInclude.Include.NON_NULL)
@JsonIgnoreProperties(ignoreUnknown = true)
class Client {

    String id

    @JsonProperty("client_id")
    String clientId

    @JsonProperty("client_name")
    ClientName clientName

    @JsonProperty("client_short_name")
    ClientShortName clientShortName

    @JsonProperty("institution_metainfo")
    InstitutionMetainfo institutionMetainfo

    @JsonProperty("redirect_uris")
    Set<String> redirectUris

    @JsonProperty("token_request_allowed_ip_addresses")
    Set<String> tokenRequestAllowedIpAddresses

    @JsonProperty("token_endpoint_auth_method")
    String tokenEndpointAuthMethod

    @JsonProperty("post_logout_redirect_uris")
    Set<String> postLogoutRedirectUris

    @JsonProperty("backchannel_logout_uri")
    String backchannelLogoutUri

    Set<String> scope

    @JsonProperty(value = "_systemTest_secret", access = JsonProperty.Access.WRITE_ONLY)
    String secret

    String description

    @JsonProperty("info_notification_emails")
    Set<String> infoNotificationEmails

    @JsonProperty("client_contacts")
    Set<ClientContact> clientContacts

    @JsonProperty("sla_notification_emails")
    Set<String> slaNotificationEmails

    @JsonProperty("is_user_consent_required")
    Boolean isUserConsentRequired

    @JsonProperty("client_type")
    ClientType clientType = ClientType.DEFAULT

    @JsonProperty("session_lifespan")
    String sessionLifespan

    @JsonProperty("access_token_jwt_enabled")
    Boolean accessTokenJwtEnabled

    @JsonProperty("access_token_audience_uris")
    List<String> accessTokenAudienceUris

    @JsonProperty("allow_secured_app_web_session")
    Boolean allowSecuredAppWebSession

    @JsonProperty("secured_app_session_max_duration")
    String securedAppSessionMaxDuration

    @JsonProperty("access_token_lifespan")
    String accessTokenLifespan

    @JsonProperty("minimum_acr_value")
    String minimumAcrValue

    @JsonProperty("skip_user_consent_client_ids")
    Set<String> skipUserConsentClientIds

    @JsonProperty("paasuke_parameters")
    String paasukeParameters

    // Base64 encoded
    @JsonProperty("client_logo")
    String clientLogo

    @JsonProperty("created_at")
    String createdAt

    @JsonProperty("updated_at")
    String updatedAt

    @JsonIgnore
    String getRedirectUri() {
        redirectUris.first()
    }

    @JsonIgnore
    String getPostLogoutRedirectUri() {
        postLogoutRedirectUris.first()
    }

    @JsonIgnore
    String getFullBaseUrl() {
        URI uri = URI.create(redirectUri)
        "${uri.scheme}://${uri.authority}"
    }
}

@Canonical
@JsonInclude(JsonInclude.Include.NON_NULL)
@JsonIgnoreProperties(ignoreUnknown = true)
class ClientName {
    String et
    String en
    String ru
}

@Canonical
@JsonInclude(JsonInclude.Include.NON_NULL)
@JsonIgnoreProperties(ignoreUnknown = true)
class ClientShortName {
    String et
    String en
    String ru
}

@Canonical
@JsonInclude(JsonInclude.Include.NON_NULL)
@JsonIgnoreProperties(ignoreUnknown = true)
class InstitutionMetainfo {
    String name

    @JsonProperty("registry_code")
    String registryCode
    InstitutionType type
}

@Canonical
@JsonInclude(JsonInclude.Include.NON_NULL)
@JsonIgnoreProperties(ignoreUnknown = true)
class InstitutionType {
    String type
}

@Canonical
@JsonInclude(JsonInclude.Include.NON_NULL)
@JsonIgnoreProperties(ignoreUnknown = true)
class ClientContact {
    String name
    String email
    String phone
    String department
}
