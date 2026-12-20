module github.com/jsandas/tls-vuln-checker/integrationtests

go 1.27.0

replace github.com/jsandas/tls-vuln-checker => ../

require github.com/jsandas/tls-vuln-checker v0.0.0-00010101000000-000000000000

require (
	github.com/jsandas/starttls-go v1.1.0 // indirect
	github.com/jsandas/tls-simulator v1.2.0 // indirect
	golang.org/x/crypto v0.59.0 // indirect
)
