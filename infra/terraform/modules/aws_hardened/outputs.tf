output "audit_bucket_name" {
  value = aws_s3_bucket.audit_reports.id
}

output "ec2_instance_id" {
  value = aws_instance.hardened_node.id
}

output "kms_key_arn" {
  value = aws_kms_key.platform.arn
}
