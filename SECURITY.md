# Security

Please report security problems privately, not in a public issue: use **Security → Report a vulnerability** on the GitHub repository. You will get a reply as soon as a maintainer can look at it.

Worth knowing about how tunmon works:

- The dashboard and API listen on `127.0.0.1:7878` only, with no login. Do not change `listen` to a public address without putting authentication in front of it.
- tunmon only reads local tunnel status endpoints and sends plain GET requests to your own hostnames. It never reads tunnel tokens or credentials files.
