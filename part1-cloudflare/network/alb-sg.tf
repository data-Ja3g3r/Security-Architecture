# Security groups for the target design in NETWORK.md (fictional). AWS provider ~> 5.0.
# Validate-only, nothing is applied.
#
# Changes from the version handed over (reasoning in NETWORK.md):
#  - alb-public: 443 only from Cloudflare's published ranges (managed prefix lists),
#    never 0.0.0.0/0. Cloudflare IPs alone prove "came through Cloudflare", not "came
#    through OUR zone", so the ALB also requires our origin-pull client certificate
#    (mTLS, alb-mtls.tf). Egress limited to the VPC, where the ingress targets live.
#  - wp-blog: no inbound rule at all. The blog is published through a Cloudflare
#    Tunnel (outbound only) and administered through SSM Session Manager, so port 22
#    and the public IP go away. Egress limited to what cloudflared, SSM and updates use.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 4.52"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

variable "vpc_id" {
  type    = string
  default = "vpc-0abc1234def567890"
}

variable "vpc_cidr" {
  type        = string
  description = "CIDR of the VPC; the ALB only needs to reach targets inside it"
  default     = "10.20.0.0/16"
}

# Cloudflare's published edge ranges (https://www.cloudflare.com/ips/), read at plan
# time, so a scheduled `terraform plan` shows drift when Cloudflare adds a range.
data "cloudflare_ip_ranges" "edge" {}

resource "aws_ec2_managed_prefix_list" "cloudflare_v4" {
  name           = "cloudflare-edge-ipv4"
  address_family = "IPv4"
  # A prefix list counts as max_entries rules in every SG that references it
  # (default quota: 60 inbound rules per SG). 15 ranges today, room for 20.
  max_entries = 20

  dynamic "entry" {
    for_each = toset(data.cloudflare_ip_ranges.edge.ipv4_cidr_blocks)
    content {
      cidr        = entry.value
      description = "Cloudflare edge"
    }
  }
}

resource "aws_ec2_managed_prefix_list" "cloudflare_v6" {
  name           = "cloudflare-edge-ipv6"
  address_family = "IPv6"
  max_entries    = 10 # 7 ranges today

  dynamic "entry" {
    for_each = toset(data.cloudflare_ip_ranges.edge.ipv6_cidr_blocks)
    content {
      cidr        = entry.value
      description = "Cloudflare edge"
    }
  }
}

resource "aws_security_group" "alb_public" {
  name        = "alb-public"
  description = "Public ALB for k8s ingress"
  vpc_id      = var.vpc_id

  ingress {
    description     = "HTTPS from Cloudflare edge only (IPv4 + IPv6)"
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    prefix_list_ids = [aws_ec2_managed_prefix_list.cloudflare_v4.id, aws_ec2_managed_prefix_list.cloudflare_v6.id]
  }

  egress {
    description = "To ingress-nginx targets inside the VPC only"
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }
}

resource "aws_security_group" "wp_blog" {
  name        = "wp-blog"
  description = "WordPress marketing blog"
  vpc_id      = var.vpc_id

  # No ingress blocks on purpose: no 80/443 (the tunnel is outbound), no 22 (SSM).

  egress {
    description = "cloudflared to Cloudflare edge (tunnel, QUIC)"
    from_port   = 7844
    to_port     = 7844
    protocol    = "udp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "cloudflared to Cloudflare edge (tunnel, HTTP/2 fallback)"
    from_port   = 7844
    to_port     = 7844
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "HTTPS: SSM agent, OS and WordPress updates, cloudflared API"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
