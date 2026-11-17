ephemeral "selectel_secretsmanager_secret_v1" "secret_1" {
  key        = "secret"
  project_id = selectel_vpc_project_v2.project_1.id
}
