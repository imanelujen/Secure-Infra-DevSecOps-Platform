package terraform.security

# OPA/Rego policy to evaluate Terraform JSON plans against CIS / ISO 27001 controls.

deny[msg] {
  resource := input.resource_changes[_]
  resource.type == "aws_security_group"
  ingress := resource.change.after.ingress[_]
  ingress.from_port <= 22
  ingress.to_port >= 22
  cidr := ingress.cidr_blocks[_]
  cidr == "0.0.0.0/0"
  msg := sprintf("CIS 5.2 violation: Security group '%s' exposes SSH (port 22) to 0.0.0.0/0", [resource.address])
}

deny[msg] {
  resource := input.resource_changes[_]
  resource.type == "aws_s3_bucket_public_access_block"
  after := resource.change.after
  not after.block_public_acls
  msg := sprintf("CIS 2.1.5 violation: S3 bucket '%s' must block public ACLs", [resource.address])
}

deny[msg] {
  resource := input.resource_changes[_]
  resource.type == "aws_instance"
  meta := resource.change.after.metadata_options[_]
  meta.http_tokens != "required"
  msg := sprintf("CIS EC2 violation: Instance '%s' must enforce IMDSv2 (http_tokens = required)", [resource.address])
}
