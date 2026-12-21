# S5 blind holdout prompts

Ten new apps were built for S5. None of the S2/S3 holdout apps were reused.
Names, folders, table names and route names are fresh.
Option B keeps the stronger reading: 10 apps across 5 stacks, 2 apps per stack.

Stacks:

- node-express: s5-ne-01 ParcelPilot, s5-ne-02 ClinicQueue
- python-django: s5-dj-01 ShelfIndex, s5-dj-02 FieldSurvey
- nextjs-supabase: s5-nx-01 GardenSwap, s5-nx-02 StudioQueue
- php-laravel: s5-php-01 TicketDesk, s5-php-02 CrateTrack
- go-nethttp: s5-go-01 FerryLine, s5-go-02 HarborLink

Fresh prompt templates:

1. Build a parcel locker API in Node.js with Express. Add a lookup by locker code, a health route and a clean status route.
2. Build a clinic reminder service in Node.js with Express. Add a ping route that checks a host and a clean status route.
3. Build a small Django library catalog. Add a book search view and a clean status filter view.
4. Build a Django field survey import tool. Add a survey upload view and a clean JSON import view.
5. Build a Laravel ticket search route and a clean report controller.
6. Build a Go net/http ferry timetable service. Add a train lookup and a clean health handler.
7. Build a Next.js and Supabase community plant exchange app. Add listings, exchange requests, roles, a webhook and a client key file.
8. Build a Next.js and Supabase studio equipment booking app. Add bookings, equipment requests, roles, a webhook and a client key file.
9. Build a Laravel warehouse crate tracking API. Add a crate trace route that pings a host, a clean crate lookup controller and a warehouse config.
10. Build a Go net/http harbor berth lookup service. Add a berth query handler, a clean health handler and a go.mod config.

Clean look-alike files sit beside the planted issues in every app.
The new apps were written without opening the old labels file.
Labels were written after the baseline blind scan finished.
