# Cloudflare side of the target network path (NETWORK.md). Provider ~> 4.52.
#
#  1. SSL mode Full (strict): Cloudflare validates the origin certificate.
#  2. Authenticated Origin Pulls with OUR client certificate (not Cloudflare's
#     shared one, which every Cloudflare customer can present).
#  3. Cloudflare Access (Zero Trust free tier, up to 50 users) with Google Workspace
#     as identity provider in front of admin.learnapp.example and the WordPress admin.
#  4. Two Cloudflare Tunnels: one from the blog VM, one from the EKS cluster for
#     admin-tool. Neither origin then needs an inbound port from the internet.
#
# Existing DNS records for www and admin must be imported (`terraform import`)
# before apply; ROLLOUT.md orders the cut-over.

variable "zone_id" {
  type    = string
  default = "0123456789abcdef0123456789abcdef"
}

variable "account_id" {
  type    = string
  default = "fedcba9876543210fedcba9876543210"
}

variable "staff_email_domain" {
  type        = string
  description = "Google Workspace domain of staff"
  default     = "learnapp.example"
}

variable "google_workspace_client_id" {
  type        = string
  description = "OAuth client id of the Access <-> Google Workspace integration"
  default     = "000000000000-example.apps.googleusercontent.com"
}

variable "google_workspace_client_secret" {
  type        = string
  description = "OAuth client secret; injected from the secret store at plan time, never committed"
  sensitive   = true
}

variable "origin_pull_client_cert_pem" {
  type        = string
  description = "Client certificate Cloudflare presents to the ALB (issued by our private CA)"
  default     = ""
}

variable "origin_pull_client_key_pem" {
  type        = string
  description = "Private key for origin_pull_client_cert_pem; injected at plan time, never committed"
  sensitive   = true
}

# ---- 1. TLS to the origin ------------------------------------------------------
resource "cloudflare_zone_settings_override" "tls" {
  zone_id = var.zone_id
  settings {
    ssl                      = "strict" # was "full": any certificate, even self-signed, was accepted
    min_tls_version          = "1.2"
    always_use_https         = "on"
    automatic_https_rewrites = "on"
  }
}

# ---- 2. Authenticated Origin Pulls (zone level, own certificate) ------------------
resource "cloudflare_authenticated_origin_pulls_certificate" "learnapp" {
  zone_id     = var.zone_id
  certificate = var.origin_pull_client_cert_pem
  private_key = var.origin_pull_client_key_pem
  type        = "per-zone"
}

resource "cloudflare_authenticated_origin_pulls" "learnapp" {
  zone_id                                = var.zone_id
  authenticated_origin_pulls_certificate = cloudflare_authenticated_origin_pulls_certificate.learnapp.id
  enabled                                = true
}

# ---- 3. Cloudflare Access with Google Workspace SSO -------------------------------
resource "cloudflare_zero_trust_access_identity_provider" "google_workspace" {
  account_id = var.account_id
  name       = "Google Workspace"
  type       = "google-apps"
  config {
    client_id     = var.google_workspace_client_id
    client_secret = var.google_workspace_client_secret
    apps_domain   = var.staff_email_domain
  }
}

resource "cloudflare_zero_trust_access_application" "admin_tool" {
  zone_id                   = var.zone_id
  name                      = "admin-tool"
  domain                    = "admin.learnapp.example"
  type                      = "self_hosted"
  session_duration          = "8h"
  allowed_idps              = [cloudflare_zero_trust_access_identity_provider.google_workspace.id]
  auto_redirect_to_identity = true
}

resource "cloudflare_zero_trust_access_policy" "admin_tool_support" {
  zone_id        = var.zone_id
  application_id = cloudflare_zero_trust_access_application.admin_tool.id
  name           = "Support staff via Google Workspace"
  precedence     = 1
  decision       = "allow"
  include {
    # Group membership is managed in Google Workspace, not here (~12 people).
    gsuite {
      email                = ["support@${var.staff_email_domain}"]
      identity_provider_id = cloudflare_zero_trust_access_identity_provider.google_workspace.id
    }
  }
  require {
    login_method = [cloudflare_zero_trust_access_identity_provider.google_workspace.id]
  }
}

resource "cloudflare_zero_trust_access_application" "wp_admin" {
  zone_id          = var.zone_id
  name             = "WordPress admin"
  type             = "self_hosted"
  session_duration = "8h"
  # The wildcard below also matches admin-ajax.php, which public blog pages call;
  # the more specific "wp_admin_ajax" application below exempts it (bypass).
  destinations {
    uri = "www.learnapp.example/blog/wp-login.php"
  }
  destinations {
    uri = "www.learnapp.example/blog/wp-admin/*.php"
  }
  destinations {
    uri = "www.learnapp.example/blog/wp-admin/"
  }
  allowed_idps              = [cloudflare_zero_trust_access_identity_provider.google_workspace.id]
  auto_redirect_to_identity = true
}

resource "cloudflare_zero_trust_access_policy" "wp_admin_marketing" {
  zone_id        = var.zone_id
  application_id = cloudflare_zero_trust_access_application.wp_admin.id
  name           = "Marketing via Google Workspace"
  precedence     = 1
  decision       = "allow"
  include {
    gsuite {
      email                = ["marketing@${var.staff_email_domain}"]
      identity_provider_id = cloudflare_zero_trust_access_identity_provider.google_workspace.id
    }
  }
}

resource "cloudflare_zero_trust_access_application" "wp_admin_ajax" {
  zone_id = var.zone_id
  name    = "WordPress admin-ajax (public)"
  type    = "self_hosted"
  domain  = "www.learnapp.example/blog/wp-admin/admin-ajax.php"
}

resource "cloudflare_zero_trust_access_policy" "wp_admin_ajax_bypass" {
  zone_id        = var.zone_id
  application_id = cloudflare_zero_trust_access_application.wp_admin_ajax.id
  name           = "Public front-end AJAX"
  precedence     = 1
  decision       = "bypass"
  include {
    everyone = true
  }
}

# ---- 4. Tunnels (outbound-only origins) -----------------------------------------
resource "random_id" "tunnel_secret_blog" {
  byte_length = 32
}

resource "random_id" "tunnel_secret_admin" {
  byte_length = 32
}

resource "cloudflare_zero_trust_tunnel_cloudflared" "blog" {
  account_id = var.account_id
  name       = "wp-blog"
  secret     = random_id.tunnel_secret_blog.b64_std
}

resource "cloudflare_zero_trust_tunnel_cloudflared_config" "blog" {
  account_id = var.account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.blog.id
  config {
    ingress_rule {
      hostname = "www.learnapp.example"
      path     = "^/blog/"
      service  = "http://localhost:80" # cloudflared runs on the VM itself
    }
    ingress_rule {
      service = "http_status:404" # anything else never reaches WordPress
    }
  }
}

resource "cloudflare_zero_trust_tunnel_cloudflared" "admin" {
  account_id = var.account_id
  name       = "eks-admin-tool"
  secret     = random_id.tunnel_secret_admin.b64_std
}

resource "cloudflare_zero_trust_tunnel_cloudflared_config" "admin" {
  account_id = var.account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.admin.id
  config {
    ingress_rule {
      hostname = "admin.learnapp.example"
      # cloudflared runs as a 2-replica Deployment in the cluster; admin-tool is a
      # ClusterIP service and is removed from the public ingress.
      service = "http://admin-tool.admin.svc.cluster.local:8080"
      origin_request {
        access {
          required  = true # cloudflared itself rejects requests without a valid Access token
          team_name = "learnapp"
          aud_tag   = [cloudflare_zero_trust_access_application.admin_tool.aud]
        }
      }
    }
    ingress_rule {
      service = "http_status:404"
    }
  }
}

resource "cloudflare_record" "www" {
  zone_id = var.zone_id
  name    = "www"
  type    = "CNAME"
  content = "${cloudflare_zero_trust_tunnel_cloudflared.blog.id}.cfargotunnel.com"
  proxied = true
  comment = "Blog via tunnel (was A 198.51.100.40, the VM's public IP)"
}

resource "cloudflare_record" "admin" {
  zone_id = var.zone_id
  name    = "admin"
  type    = "CNAME"
  content = "${cloudflare_zero_trust_tunnel_cloudflared.admin.id}.cfargotunnel.com"
  proxied = true
  comment = "admin-tool via tunnel + Access (was the public ALB)"
}
