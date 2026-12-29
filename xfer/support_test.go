// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

//go:build support

package xfer

import (
	"flag"
	"net/netip"
	"os"
	"strings"
	"testing"
)

// managedOnly: tests of what a managed PC does and the support program does not. Every other
// test of this package runs with the tag too, unchanged. What stands in their place is
// rules_support_test.go and ends_support_test.go.
var managedOnly = []string{
	// a delete for good
	"TestDeleteToTheBin", "TestTheBinsLimit", "TestDeleteAFolder", "TestDeleteForGood", "TestDeleteForGoodLooksAgain",
	"TestTheItemIsTheOneThatWasListed", "TestACloudFolderThatIsNotFilledIsNotEmpty", "TestTheShellGetsTheSignedItem",
	"TestActionsThroughEveryLeg", "TestAnActionHeldTooLongIsNotStarted", "TestACopyOnAnotherVolumeIsNotAsListed",
	// a part that is kept, resumed, or deleted by the clean list
	"TestResumeAfterADrop", "TestResumeWithATamperedPartDiffers", "TestCleanerDeletesOnlyListedParts",
	"TestPlainEndKeepsAWrittenPart", "TestDropThenRevokeDeletesTheKeptPart", "TestCleanWaitsForTheUnlock",
	// the person is whoever was signed in first, and not the one given from outside
	"TestTheProcessIsTheSessionsUsers", "TestFilesStayWithTheFirstUser", "TestEveryChangingCheckComesAfterTheID",
	// no_right when no session is registered (here: TestAnIDIsRememberedAfterTheEnd)
	"TestTheServiceRemembersAfterTheSessionsEnd",
}

func TestMain(m *testing.M) {
	flag.Parse()
	skip := "^(" + strings.Join(managedOnly, "|") + ")$"
	// its flood begins after one answer, and here an upload's first is not yet the open's (TestAFloodingHelperIsEnded)
	skip += "|^TestHostileHelperCannotHoldOrFeedTheService$/^flood$"
	if f := flag.Lookup("test.skip"); f.Value.String() != "" {
		skip += "|" + f.Value.String()
	}
	flag.Set("test.skip", skip)
	testsNameNobody.Store(true)
	os.Exit(m.Run())
}

// slowFS (customer_rules_test.go) hides everything but FS.
func (s *slowFS) OwnSID() (string, error)     { return s.FS.(profileFS).OwnSID() }
func (s *slowFS) Profiles() (Profiles, error) { return s.FS.(profileFS).Profiles() }
func (s *slowFS) WhereIs(p string) string     { return s.FS.(profileFS).WhereIs(p) }
func (s *slowFS) ThisPC() ([]string, []netip.Addr, error) {
	return s.FS.(profileFS).ThisPC()
}
