// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package winproc

// outsideMayHelp: Windows refused a start; is it worth one more try outside the job the caller is in? made:
// the process was made and o.Job was refused for it; inOther: it was then in another job already. Not made:
// only "access denied" is what a job of another session answers, and only when the caller is in a job.
func outsideMayHelp(made, inOther, denied bool, callerInJob func() bool) bool {
	if made {
		return inOther
	}
	return denied && callerInJob()
}
