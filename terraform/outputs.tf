output "service_url" {
  value       = google_cloud_run_v2_service.watchlist.uri
  description = "Cloud Run service direct URI. Direct public access is disabled via ingress control."
}

output "image" {
  value = local.image
}

output "service_account" {
  value = google_service_account.runtime.email
}

output "proxy_command" {
  value       = "gcloud run services proxy ${var.service_name} --region ${var.region} --project ${var.project_id} --port 8080"
  description = "Reach the private service on http://127.0.0.1:8080/."
}

output "load_balancer_ip" {
  value       = google_compute_global_address.watchlist_lb_ip.address
  description = "Public IP address of the Cloud Armor protected Application Load Balancer."
}

output "load_balancer_url" {
  value       = "http://${google_compute_global_address.watchlist_lb_ip.address}/"
  description = "URL to access the watchlist app through Cloud Armor and the Load Balancer."
}
