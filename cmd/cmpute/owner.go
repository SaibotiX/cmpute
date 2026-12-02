package main

import (
	"context"
	"fmt"
	"io"
	"path/filepath"

	"github.com/SaibotiX/cmpute/internal/control"
)

func status(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	set, dir := flags(args, stderr)
	if _, err := parse(set, args, 0, 0, "status"); err != nil {
		return err
	}
	s, err := control.NewClient(*dir).Status(ctx)
	if err != nil {
		return err
	}
	line := func(label, text string) { fmt.Fprintf(stdout, "%-10s%s\n", label+":", text) }
	for _, said := range s.Lines() {
		line(said[0], said[1])
	}
	line("window", "cmpute open    (served on http://"+s.Gateway+"/)")
	for _, own := range s.Sites {
		if own.Problem != "" {
			line("site", own.Name+"  cannot be used: "+own.Problem)
			continue
		}
		line("site", own.Name+"  "+own.Address)
	}
	for _, address := range s.Pinned {
		line("pinned", address)
	}
	return nil
}

func publish(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	set, dir := flags(args, stderr)
	arguments, err := parse(set, args, 2, 2, "publish NAME DIRECTORY")
	if err != nil {
		return err
	}
	directory, err := filepath.Abs(arguments[1])
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Publishing %s through the network; a large site takes a while.\n", directory)
	p, err := control.NewClient(*dir).Publish(ctx, arguments[0], directory)
	if err != nil {
		return err
	}
	if p.Created {
		fmt.Fprintf(stdout, "Created the site %q. Its key is %s:\nwhoever has that file can publish to the site, and without it nobody can. Keep a copy.\n",
			p.Name, filepath.Join(*dir, "sites", p.Name+".key"))
	}
	fmt.Fprintf(stdout, "Published version %d of %q: %d blocks, held by %d contributors.\n", p.Seq, p.Name, p.Blocks, p.Replicas)
	fmt.Fprintf(stdout, "Address: %s\nOpen it: cmpute open %s\n", p.Address, p.Address)
	fmt.Fprintln(stdout, "The site is private until you give its address to someone: whoever has the address can")
	fmt.Fprintln(stdout, "read the site and pass the address on, and nobody else can find or read it.")
	return nil
}

func pin(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	set, dir := flags(args, stderr)
	arguments, err := parse(set, args, 1, 1, args[0]+" ADDRESS")
	if err != nil {
		return err
	}
	client, address := control.NewClient(*dir), arguments[0]
	if args[0] == "unpin" {
		if err := client.Unpin(ctx, address); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "This node no longer keeps the site alive.")
		return nil
	}
	if err := client.Pin(ctx, address); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "Pinned. While this node runs, it keeps the site in the network and follows its new versions.")
	return nil
}
