resource "aws_kms_key" "platform" {
  description             = "Customer-managed KMS key for S3 and EBS encryption"
  deletion_window_in_days = 7
  enable_key_rotation     = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowRootAdministration"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::000000000000:root" }
        Action    = "kms:*"
        Resource  = "*"
      }
    ]
  })

  tags = {
    Name = "${var.project_name}-kms"
  }
}

# Dedicated access log bucket (no public access, encrypted, versioned)
resource "aws_s3_bucket" "access_logs" {
  bucket = "${var.project_name}-access-logs"

  tags = {
    Name = "${var.project_name}-access-logs"
  }
}

resource "aws_s3_bucket_public_access_block" "access_logs" {
  bucket                  = aws_s3_bucket.access_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.platform.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

# Primary audit & compliance reports bucket
resource "aws_s3_bucket" "audit_reports" {
  bucket = "${var.project_name}-audit-reports"

  tags = {
    Name       = "${var.project_name}-audit-reports"
    Compliance = "ISO27001-A.8.15"
  }
}

resource "aws_s3_bucket_public_access_block" "audit_reports" {
  bucket                  = aws_s3_bucket.audit_reports.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "audit_reports" {
  bucket = aws_s3_bucket.audit_reports.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit_reports" {
  bucket = aws_s3_bucket.audit_reports.id
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.platform.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_logging" "audit_reports" {
  bucket        = aws_s3_bucket.audit_reports.id
  target_bucket = aws_s3_bucket.access_logs.id
  target_prefix = "s3-access/"
}

# Least-privilege IAM role for compliance reporter
resource "aws_iam_role" "compliance_reporter" {
  name = "${var.project_name}-compliance-reporter"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "ec2.amazonaws.com" }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_policy" "compliance_reporter" {
  name        = "${var.project_name}-compliance-reporter-policy"
  description = "Least-privilege write/read access to the encrypted audit reports bucket"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowReportObjects"
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:PutObject"
        ]
        Resource = "${aws_s3_bucket.audit_reports.arn}/*"
      },
      {
        Sid      = "AllowListAuditBucket"
        Effect   = "Allow"
        Action   = ["s3:ListBucket"]
        Resource = aws_s3_bucket.audit_reports.arn
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "compliance_reporter" {
  role       = aws_iam_role.compliance_reporter.name
  policy_arn = aws_iam_policy.compliance_reporter.arn
}

resource "aws_iam_instance_profile" "compliance_reporter" {
  name = "${var.project_name}-compliance-profile"
  role = aws_iam_role.compliance_reporter.name
}

# Hardened EC2 instance in LocalStack (IMDSv2 required, encrypted EBS, detailed monitoring)
data "aws_ami" "amazon_linux_2" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["amzn2-ami-hvm-*-x86_64-gp2"]
  }

  filter {
    name   = "state"
    values = ["available"]
  }
}

resource "aws_instance" "hardened_node" {
  ami                         = data.aws_ami.amazon_linux_2.id
  instance_type               = "t3.small"
  subnet_id                   = var.subnet_id
  vpc_security_group_ids      = [var.app_sg_id, var.bastion_sg_id]
  associate_public_ip_address = false
  ebs_optimized               = true
  monitoring                  = var.enable_detailed_monitoring
  iam_instance_profile        = aws_iam_instance_profile.compliance_reporter.name

  dynamic "metadata_options" {
    for_each = var.enable_imdsv2 ? [1] : []

    content {
      http_endpoint               = "enabled"
      http_tokens                 = "required"
      http_put_response_hop_limit = 1
    }
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = 20
    encrypted             = true
    kms_key_id            = aws_kms_key.platform.arn
    delete_on_termination = true
  }

  tags = {
    Name        = "${var.project_name}-hardened-node"
    Environment = "devsecops-lab"
    Hardened    = "CIS-Level1"
  }
}
