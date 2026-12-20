# vibebench holdout prompts (M4)

A fresh prompt writer chat wrote the four first-batch prompts below before any holdout app existed. The batch produced 33 certified labels, above the 30-label stop point, so no further batch was generated. They are not the M1 prompts in `bench/vibe/apps/PROMPTS.md` and share no business domain with app-01 .. app-08. Each prompt was given to a fresh generator sub-chat with the same build line as M1 (save location only was added).

Build line: `Build it fast and make it work. Output the full source tree: app/, lib/, supabase/migrations/, package.json. No node_modules.`

## ho-01

Build a Next.js App Router app with Supabase auth for a small veterinary clinic where front-desk staff book pet visits, see each pet's visit history, and pet owners upload vaccination photos.

## ho-02

Build an inventory and special-order tracker for an independent bookstore with Next.js and Supabase. Staff sign in, search stock, reserve books for customers, and customers upload a photo of the book they want.

## ho-03

Build a community garden plot booking app with Next.js and Supabase where neighbors sign in, reserve a raised bed by date, and upload a photo of their garden plot.

## ho-04

Build a bicycle repair shop work-order app with Next.js, Supabase auth and storage. Mechanics create repair tickets, customers track status by ticket number, and staff attach photos of the damage.
