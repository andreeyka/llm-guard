package inspector

import (
	"context"
	"slices"

	"github.com/andreeyka/llm-guard/console/journal"
)

// PrivateView also hides bodies captured during an earlier run with originals enabled.
type PrivateView struct{ Reader }

// Flows returns the reader's page with request paths cleared.
func (v PrivateView) Flows(ctx context.Context, q journal.FlowQuery) (journal.FlowPage, error) {
	p, e := v.Reader.Flows(ctx, q)
	for i := range p.Items {
		p.Items[i].Path = ""
	}
	return p, e
}

// Flow returns the record without original values: it clears the path, the
// original request and both responses, the sent request unless originals
// were omitted when it was captured, and each hit's original value and path.
func (v PrivateView) Flow(ctx context.Context, id string) (journal.Record, error) {
	r, e := v.Reader.Flow(journal.WithoutOriginals(ctx), id)
	r.Hits = slices.Clone(r.Hits)
	r.Path = ""
	r.OriginalRequest, r.ReceivedResponse, r.ClientResponse = journal.Body{}, journal.Body{}, journal.Body{}
	if !r.OriginalsOmitted {
		r.SentRequest = journal.Body{}
	}
	for i := range r.Hits {
		r.Hits[i].Original = ""
		r.Hits[i].Path = ""
	}
	return r, e
}

// Hits returns the reader's hit page with each hit's original value and
// path cleared.
func (v PrivateView) Hits(ctx context.Context, id string, l int, cursor string) (journal.HitPage, error) {
	p, e := v.Reader.Hits(journal.WithoutOriginals(ctx), id, l, cursor)
	p.Items = slices.Clone(p.Items)
	for i := range p.Items {
		p.Items[i].Original = ""
		p.Items[i].Path = ""
	}
	return p, e
}

// MetadataView hides every stored body, including records captured before
// bodies were disabled. Placeholders, metrics and disclosed finding values
// stay visible unless PrivateView also withholds originals.
type MetadataView struct{ Reader }

// Flow returns the record with every body reduced to its total size and
// BodiesOmitted set. Hit originals are cleared unless ctx discloses them.
func (v MetadataView) Flow(ctx context.Context, id string) (journal.Record, error) {
	r, e := v.Reader.Flow(ctx, id)
	r.BodiesOmitted = true
	r.OriginalRequest = journal.Body{TotalBytes: r.OriginalRequest.TotalBytes}
	r.SentRequest = journal.Body{TotalBytes: r.SentRequest.TotalBytes}
	r.ReceivedResponse = journal.Body{TotalBytes: r.ReceivedResponse.TotalBytes}
	r.ClientResponse = journal.Body{TotalBytes: r.ClientResponse.TotalBytes}
	if !journal.Disclosed(ctx) {
		r.Hits = slices.Clone(r.Hits)
		for i := range r.Hits {
			r.Hits[i].Original = ""
		}
	}
	return r, e
}

// Hits returns the reader's hit page with each hit's original value cleared
// unless ctx discloses them.
func (v MetadataView) Hits(ctx context.Context, id string, l int, cursor string) (journal.HitPage, error) {
	p, e := v.Reader.Hits(ctx, id, l, cursor)
	if !journal.Disclosed(ctx) {
		p.Items = slices.Clone(p.Items)
		for i := range p.Items {
			p.Items[i].Original = ""
		}
	}
	return p, e
}
