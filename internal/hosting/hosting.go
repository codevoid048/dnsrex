// Package hosting guesses the hosting or CDN provider from a CNAME chain.
// It is a hint, not attribution: ASN based detection arrives with the
// HTTP/TLS probe in step 2.
package hosting

import "strings"

var suffixes = []struct{ suffix, provider string }{
	{".cloudfront.net", "AWS CloudFront"},
	{".elb.amazonaws.com", "AWS ELB"},
	{".s3.amazonaws.com", "AWS S3"},
	{".s3-website", "AWS S3 website"},
	{".amazonaws.com", "AWS"},
	{".awsglobalaccelerator.com", "AWS Global Accelerator"},
	{".cdn.cloudflare.net", "Cloudflare"},
	{".cloudflare.net", "Cloudflare"},
	{".pages.dev", "Cloudflare Pages"},
	{".workers.dev", "Cloudflare Workers"},
	{".akamaiedge.net", "Akamai"},
	{".akamai.net", "Akamai"},
	{".edgekey.net", "Akamai"},
	{".edgesuite.net", "Akamai"},
	{".fastly.net", "Fastly"},
	{".fastlylb.net", "Fastly"},
	{".azureedge.net", "Azure CDN"},
	{".azurefd.net", "Azure Front Door"},
	{".azurewebsites.net", "Azure App Service"},
	{".cloudapp.azure.com", "Azure"},
	{".cloudapp.net", "Azure"},
	{".trafficmanager.net", "Azure Traffic Manager"},
	{".blob.core.windows.net", "Azure Blob Storage"},
	{".googlehosted.com", "Google"},
	{".googleusercontent.com", "Google Cloud"},
	{".appspot.com", "Google App Engine"},
	{".run.app", "Google Cloud Run"},
	{".firebaseapp.com", "Firebase"},
	{".web.app", "Firebase"},
	{".github.io", "GitHub Pages"},
	{".gitlab.io", "GitLab Pages"},
	{".herokuapp.com", "Heroku"},
	{".herokudns.com", "Heroku"},
	{".vercel-dns.com", "Vercel"},
	{".vercel.app", "Vercel"},
	{".netlify.app", "Netlify"},
	{".netlify.com", "Netlify"},
	{".fly.dev", "Fly.io"},
	{".render.com", "Render"},
	{".onrender.com", "Render"},
	{".myshopify.com", "Shopify"},
	{".shopify.com", "Shopify"},
	{".wpengine.com", "WP Engine"},
	{".pantheonsite.io", "Pantheon"},
	{".zendesk.com", "Zendesk"},
	{".freshdesk.com", "Freshdesk"},
	{".helpscoutdocs.com", "Help Scout"},
	{".readthedocs.io", "Read the Docs"},
	{".ghost.io", "Ghost"},
	{".hubspot.net", "HubSpot"},
	{".hs-sites.com", "HubSpot"},
	{".squarespace.com", "Squarespace"},
	{".wixdns.net", "Wix"},
	{".webflow.io", "Webflow"},
	{".statuspage.io", "Atlassian Statuspage"},
	{".atlassian.net", "Atlassian"},
	{".sendgrid.net", "SendGrid"},
	{".mailgun.org", "Mailgun"},
	{".incapdns.net", "Imperva"},
	{".sucuri.net", "Sucuri"},
	{".b-cdn.net", "Bunny CDN"},
	{".kxcdn.com", "KeyCDN"},
	{".stackpathdns.com", "StackPath"},
	{".edgecastcdn.net", "Edgio"},
}

// FromCNAMEs returns the first provider matched along the chain, or "".
func FromCNAMEs(chain []string) string {
	for _, c := range chain {
		c = "." + strings.ToLower(c)
		for _, s := range suffixes {
			if strings.HasSuffix(c, s.suffix) || (s.suffix == ".s3-website" && strings.Contains(c, s.suffix)) {
				return s.provider
			}
		}
	}
	return ""
}
