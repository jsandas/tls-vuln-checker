module github.com/jsandas/tls-vuln-checker/integrationtests

go 1.27.0

replace github.com/jsandas/tls-vuln-checker/v2 => ../

require (
	github.com/jsandas/debian-weakkeys v1.0.0
	github.com/jsandas/tls-simulator v1.2.1
	github.com/jsandas/tls-vuln-checker/v2 v2.0.0-00010101000000-000000000000
)

require (
	github.com/jsandas/starttls-go v1.1.0 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)
