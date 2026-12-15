output "vpc_id" {
  value = aws_vpc.main.id
}

output "private_subnet_id" {
  value = aws_subnet.private_app.id
}

output "bastion_security_group_id" {
  value = aws_security_group.bastion.id
}

output "app_security_group_id" {
  value = aws_security_group.app.id
}
