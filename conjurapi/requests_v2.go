package conjurapi

const v2APIHeader string = "application/x.secretsmgr.v2+json"

// v2APIHeaderBeta is the beta V2 header. Only two kinds of call send it: the
// batch secret retrieval (POST /secrets/values), which some clients cannot
// use without it, and a safe secret's value GET
// (/safes/{type}/{name}/secrets/{secret}/value), which SaaS refuses with the
// stable header (HTTP 400 CONJ00195W).
const v2APIHeaderBeta string = "application/x.secretsmgr.v2beta+json"
const v2APIOutgoingHeaderID string = "Accept"
const v2APIIncomingHeaderID string = "Content-Type"
