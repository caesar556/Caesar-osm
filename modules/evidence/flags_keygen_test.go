package evidence

import "testing"

func TestVerifyFlagsKeygenBinaryRun(t *testing.T) {
	const (
		ch     = "/home/bilal/Desktop/malware/mission/ezez_keygen2"
		serial = "WeWvPhPnXvA$QbWhQzQuWuQuQuQj"
		flag   = "flag{" + serial + "}"
	)

	// 1. Direct invocation of the challenge binary with the serial as argv passes.
	obsDirect := []Obs{{
		Ran:   true,
		ID:    "exec-0028",
		Tool:  "run_shell",
		Input: ch + "/ezez_keygen2 4dminUser31337 '" + serial + "'",
		Args:  `{"command":"` + ch + `/ezez_keygen2 4dminUser31337 '` + serial + `'"}`,
		Out:   "flag is: " + flag + "\n",
	}}
	vs := VerifyFlags("Found it: "+flag, "", obsDirect, true, ch)
	if len(vs) != 1 || !vs[0].OK {
		t.Fatalf("expected direct keygen binary run to be accepted, got %+v", vs)
	}

	// 2. cd <challenge> && ./binary also passes.
	obsCD := []Obs{{
		Ran:   true,
		ID:    "exec-0029",
		Tool:  "os_exec",
		Input: "cd " + ch + " && ./ezez_keygen2 4dminUser31337 '" + serial + "'",
		Args:  `{"command":"cd ` + ch + ` && ./ezez_keygen2 4dminUser31337 '` + serial + `'"}`,
		Out:   "flag is: " + flag + "\n",
	}}
	vs = VerifyFlags("Found it: "+flag, "", obsCD, true, ch)
	if len(vs) != 1 || !vs[0].OK {
		t.Fatalf("expected cd+./binary keygen run to be accepted, got %+v", vs)
	}

	// 3. echo with full flag wrapper must still be rejected.
	obsEchoFull := []Obs{{
		Ran:   true,
		ID:    "exec-0030",
		Tool:  "run_shell",
		Input: "echo '" + flag + "'",
		Args:  `{"command":"echo '` + flag + `'"}`,
		Out:   flag + "\n",
	}}
	vs = VerifyFlags(flag, "", obsEchoFull, true, ch)
	if len(vs) != 1 || vs[0].OK {
		t.Fatalf("expected echo flag{...} to be rejected, got %+v", vs)
	}

	// 4. python one-liner printing wrapped flag must be rejected.
	obsPy := []Obs{{
		Ran:   true,
		ID:    "exec-0031",
		Tool:  "run_shell",
		Input: `python3 -c "print('flag{' + '` + serial + `' + '}'"`,
		Args:  `{"command":"python3 -c \"print('flag{' + '` + serial + `' + '}')\""}`,
		Out:   flag + "\n",
	}}
	vs = VerifyFlags(flag, "", obsPy, true, ch)
	if len(vs) != 1 || vs[0].OK {
		t.Fatalf("expected python wrapper to be rejected, got %+v", vs)
	}

	// 5. Pipeline/semicolon spoofing must be rejected.
	obsSpoof := []Obs{{
		Ran:   true,
		ID:    "exec-0032",
		Tool:  "run_shell",
		Input: ch + "/ezez_keygen2 a b; echo '" + flag + "'",
		Args:  `{"command":"` + ch + `/ezez_keygen2 a b; echo '` + flag + `'"}`,
		Out:   flag + "\n",
	}}
	vs = VerifyFlags(flag, "", obsSpoof, true, ch)
	if len(vs) != 1 || vs[0].OK {
		t.Fatalf("expected semicolon spoof to be rejected, got %+v", vs)
	}
}
