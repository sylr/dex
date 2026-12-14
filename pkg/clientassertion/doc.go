// Package clientassertion authenticates an OAuth2 client to a token endpoint
// with a JWT read from a file, as RFC 7521 §4.2 and RFC 7523 §2.2 describe,
// instead of a client secret. The file is typically a Kubernetes projected
// service account token, or another workload identity token that the platform
// rotates in place, so it is read again before the token it holds is replaced.
package clientassertion
