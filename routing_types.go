package main

// This is a local view. A peer marked primary is not evidence that the far
// end allows forwarding, or that its administrator has approved our route.
type routingSource struct {
	Kind, Name, ID, Installed string
	Online, Primary           bool
}
type routingGroup struct {
	Prefix, ViaSite, IPv4 string
	Sources               []routingSource
	Issues                []string
}
type routingView struct {
	English, Complete, Accept, Online, Forwarding, NoSNAT   bool
	LAN                                                     []string
	Groups                                                  []routingGroup
	Mode, Local, Remote, Site, Host, Revision, Via, Address string
	Already, RemoteSeen, RemoteInstalled, HA, Conflict      bool
	Block                                                   string
}
