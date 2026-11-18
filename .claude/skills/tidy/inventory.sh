#!/usr/bin/env bash
# Read-only inventory of branches and worktrees for the tidy skill.
# Prints one TSV row per local branch, detached worktree and remote branch:
#   kind  name  verdict  pr  ahead  age_days  worktree  dirty
# Verdicts:
#   merged        PR merged and the branch head is the commit that was merged  -> safe to delete
#   absorbed      merging it into origin/main would change nothing              -> safe to delete
#   merged+extra  PR merged, but the branch has commits after it                -> review
#   open-pr       PR still open                                                 -> keep
#   closed        PR closed without merging                                     -> review
#   local-only    no PR; work that exists only here                             -> review
#   new           has a worktree, no commits and no PR: a session just started  -> keep
# It changes nothing: no fetch, no delete. Run `git fetch --prune origin` first.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

base=origin/main
base_tree=$(git rev-parse "$base^{tree}")
now=$(date +%s)
prs=$(gh pr list --state all --limit 1000 --json number,state,headRefName,headRefOid 2>/dev/null || echo '[]')
wt=$(git worktree list --porcelain)

classify() { # ref -> "verdict<TAB>pr<TAB>ahead<TAB>age"
  local ref=$1 name=$2 head ahead age pr state proid verdict tree
  head=$(git rev-parse "$ref")
  ahead=$(git rev-list --count "$base..$ref")
  age=$(( (now - $(git log -1 --format=%ct "$ref")) / 86400 ))
  # Prefer the PR whose head is this exact commit, else the newest PR for the branch name.
  read -r pr state proid < <(jq -r --arg n "$name" --arg h "$head" '
      [.[] | select(.headRefName == $n)] as $p
      | (([$p[] | select(.headRefOid == $h)] + ($p | sort_by(-.number)))[0]
         // {number: "-", state: "NONE", headRefOid: "-"})
      | "\(.number) \(.state) \(.headRefOid)"' <<<"$prs")
  tree=$(git merge-tree --write-tree "$base" "$ref" 2>/dev/null | head -1 || true)
  if [[ $ahead == 0 || $tree == "$base_tree" ]]; then verdict=absorbed
  elif [[ $state == MERGED && $proid == "$head" ]]; then verdict=merged
  elif [[ $state == MERGED ]]; then verdict=merged+extra
  elif [[ $state == OPEN ]]; then verdict=open-pr
  elif [[ $state == CLOSED ]]; then verdict=closed
  else verdict=local-only; fi
  printf '%s\t%s\t%s\t%s' "$verdict" "$pr" "$ahead" "$age"
}

worktree_of() { # branch -> path or -
  awk -v b="refs/heads/$1" '/^worktree /{p=$2} $0=="branch "b{print p; f=1} END{if(!f)print "-"}' <<<"$wt"
}

dirty_count() { # path -> number of changed or untracked files, or -
  [[ $1 == - ]] && { echo -; return; }
  git -C "$1" status --porcelain 2>/dev/null | wc -l | tr -d ' '
}

printf 'kind\tname\tverdict\tpr\tahead\tage_days\tworktree\tdirty\n'

git for-each-ref --format='%(refname:short)' refs/heads | while read -r b; do
  [[ $b == main ]] && continue
  path=$(worktree_of "$b")
  row=$(classify "$b" "$b")
  # A branch cut a minute ago looks absorbed; with a worktree it is someone's new work.
  if [[ $path != - && $row == absorbed$'\t'-$'\t'0$'\t'* ]]; then row=new${row#absorbed}; fi
  printf 'local\t%s\t%s\t%s\t%s\n' "$b" "$row" "$path" "$(dirty_count "$path")"
done

# Worktrees on a detached HEAD have no branch row of their own.
awk '/^worktree /{p=$2} /^HEAD /{h=$2} /^detached/{print p" "h}' <<<"$wt" | while read -r path head; do
  printf 'detached\t%s\t%s\t%s\t%s\n' "$head" "$(classify "$head" "-")" "$path" "$(dirty_count "$path")"
done

git for-each-ref --format='%(refname:short)' refs/remotes/origin | while read -r r; do
  name=${r#origin/}
  [[ $name == main || $name == HEAD || $r == origin ]] && continue
  printf 'remote\t%s\t%s\t-\t-\n' "$r" "$(classify "$r" "$name")"
done
