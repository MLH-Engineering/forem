sub vcl_fetch {
  # Fastly's default VCL only passes on `Cache-Control: private`; a bare
  # `no-store` is ignored and `#FASTLY fetch` applies the service Default TTL.
  # The cache key does not include credentials (api-key header, session), so
  # storing such a response would serve one caller's private data to anyone
  # requesting the same URL. Never store responses the origin marked as
  # private or no-store.
  if (beresp.http.Cache-Control ~ "(private|no-store)" || beresp.http.Surrogate-Control ~ "no-store") {
    set beresp.ttl = 0s;
    set beresp.grace = 0s;
    set beresp.stale_while_revalidate = 0s;
    set beresp.cacheable = false;
    set beresp.http.Surrogate-Control = "no-store";
  }
}
