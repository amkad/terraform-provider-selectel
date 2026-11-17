---
page_title: "Selectel: selectel_secretsmanager_secret_v1"
description: |-
    Reads an existing secret from Selectel Secrets Manager using public API v1.
---

# selectel_secretsmanager_secret_v1 (Ephemeral Resource)

Reads an existing secret from Selectel Secrets Manager using public API v1. For more information about Secrets Manager, see the [official Selectel documentation](https://docs.selectel.ru/en/cloud/secrets-manager/secrets/).

Requires Terraform 1.10 or later. The secret value is available only during the current Terraform operation and is not stored in the state or plan. Reference it as `ephemeral.selectel_secretsmanager_secret_v1.secret_1.value` in a context that accepts ephemeral values, such as a provider configuration, a write-only resource argument, or a child-module output marked as `ephemeral`.

## Example Usage

```terraform
ephemeral "selectel_secretsmanager_secret_v1" "secret_1" {
  key        = "secret"
  project_id = selectel_vpc_project_v2.project_1.id
}
```

## Argument Reference

* `key` - (Required) Secret name.

* `project_id` - (Required) Unique identifier of the project that contains the secret. Retrieved from the [selectel_vpc_project_v2](https://registry.terraform.io/providers/selectel/selectel/latest/docs/resources/vpc_project_v2) resource.

* `version` - (Optional) Secret version number to read. Must be at least 1. If omitted, reads the active version.

## Attributes Reference

* `value` - (Sensitive) Secret value.
