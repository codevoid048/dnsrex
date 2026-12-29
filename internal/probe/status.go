package probe

// StatusNote explains non-standard status codes that load balancers and
// proxies return, so a bare number like 464 is not a mystery. It returns ""
// for standard codes.
func StatusNote(code int) string {
	switch code {
	case 460:
		return "AWS load balancer: client closed the connection early"
	case 463:
		return "AWS load balancer: too many addresses in X-Forwarded-For"
	case 464:
		return "AWS load balancer: protocol mismatch, the target group expects HTTP/2 or gRPC"
	case 494:
		return "nginx: request header too large"
	case 495:
		return "nginx: client certificate error"
	case 496:
		return "nginx: client certificate required"
	case 497:
		return "nginx: plain HTTP sent to an HTTPS port"
	case 499:
		return "nginx: client closed the request"
	case 520:
		return "Cloudflare: unknown error from the origin"
	case 521:
		return "Cloudflare: origin refused the connection"
	case 522:
		return "Cloudflare: connection to the origin timed out"
	case 523:
		return "Cloudflare: origin unreachable"
	case 524:
		return "Cloudflare: origin did not answer in time"
	case 525:
		return "Cloudflare: TLS handshake with the origin failed"
	case 526:
		return "Cloudflare: origin certificate is invalid"
	case 530:
		return "Cloudflare: origin DNS or configuration error"
	}
	return ""
}
