// Package maskcore is the masking transaction of one request and its
// response: a Turn walks the request fields of a wire format, replaces what a
// compiled rule set finds with markers or aliases, and keeps the pairs that
// restore the response. It owns the process cache of masked fields and
// fragments. It knows nothing of HTTP, configuration files or the journal;
// the host fills a Turn and decides what happens to the request.
package maskcore
