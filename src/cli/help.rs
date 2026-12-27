//! The `weft help` text.

pub(super) fn print_help() {
    println!(
        "weft - console client for the Weft kernel (OS-2)\n\
         \n\
         usage: weft [--dir DIR] [--workspace DIR] [--socket PATH] <command> ...\n\
         \n\
         (state lives in --dir; $workspace and relative job paths resolve\n\
         against --workspace, which defaults to --dir)\n\
         \n\
         core:\n\
           init                       create or open the state directory\n\
           status                     kernel summary\n\
           identity                   show the state signing identity\n\
           verify                     verify hash chain and event signatures\n\
           log                        print the event log as JSON Lines\n\
           console                    interactive console shell\n\
           keygen [--out FILE]        create an Ed25519 identity.key (0600)\n\
           manifest sign [FILE|-]     sign a JSON manifest envelope\n\
           manifest verify ENVELOPE [--key KEY]\n\
         \n\
         daemon:\n\
           serve --socket PATH        serve JSON Lines over a Unix socket\n\
         \n\
         cas:\n\
           cas put [FILE|-]           store bytes, print sha256:<hex>\n\
           cas get HASH [--out FILE]  read bytes by hash\n\
           cas has HASH               check whether a blob exists\n\
         \n\
         capabilities:\n\
           cap grant --kind KIND [--scope SCOPE] [--max N]\n\
           cap list | cap leases | cap revoke ID | cap consume ID --amount N\n\
         \n\
         jobs:\n\
           job add [options] -- <argv...>\n\
             --id ID --priority N --max-attempts N --backoff-ms N\n\
             --cwd REL --not-before MS --input PATH --timeout-ms N\n\
             --cpu-seconds N --memory-bytes N --file-size-bytes N\n\
             --open-files N --processes N\n\
             --sandbox none|auto|required\n\
             --require KIND[:SCOPE][@MAX]   (repeatable)\n\
           job list | job show ID\n\
           job start [--now MS]       mark the next eligible job running\n\
           job run-next [--now MS]    start and execute under sandbox policy\n\
           job finish ID (--success|--fail) [--exit N] [--output-file FILE]\n\
             [--error TEXT] [--now MS]\n\
           job cancel ID [--reason TEXT] [--now MS]\n\
         \n\
         models (signed registry, one active pointer per role):\n\
           model register [FILE|-]    register a candidate/shadow/canary model card\n\
           model list | model pointers | model show ID\n\
           model stage ID [--status] candidate|shadow|canary\n\
           model promote ID [--reason TEXT]\n\
           model rollback ROLE [--reason TEXT]\n\
           model demote ID [--reason TEXT]\n\
         \n\
         traces:\n\
           trace record [FILE|-]      record signed trace metadata\n\
           trace list [--role ROLE] [--verified|--unverified] [--limit N]\n\
           trace show ID | trace stats\n\
         \n\
         state directory: --dir PATH or WEFT_HOME (default .weft)\n\
         remote client: --socket PATH (or start with `serve --socket PATH`)"
    );
}
