package ee.ria.govsso.model

import com.fasterxml.jackson.annotation.JsonIgnoreProperties
import com.fasterxml.jackson.annotation.JsonInclude
import com.fasterxml.jackson.annotation.JsonProperty
import groovy.transform.Canonical
import groovy.transform.EqualsAndHashCode

@EqualsAndHashCode(excludes = ['id', 'clientIds', 'createdAt', 'updatedAt'])
@JsonInclude(JsonInclude.Include.NON_NULL)
@JsonIgnoreProperties(ignoreUnknown = true)
class Institution {

    String id

    @JsonProperty("client_ids")
    Set<String> clientIds

    String name

    @JsonProperty("registry_code")
    String registryCode

    InstitutionType type
    String address
    String phone
    String email

    @JsonProperty("billing_settings")
    BillingSettings billingSettings

    @JsonProperty("created_at")
    String createdAt

    @JsonProperty("updated_at")
    String updatedAt
}

@Canonical
@JsonInclude(JsonInclude.Include.NON_NULL)
@JsonIgnoreProperties(ignoreUnknown = true)
class BillingSettings {
    String email
}
