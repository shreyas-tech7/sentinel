<?php

use Illuminate\Support\Facades\DB;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

Route::get('/screenings/search', function (Request $request) {
    $term = $request->query('term');
    $rows = DB::select("SELECT id, title, starts_at FROM screenings WHERE title LIKE '%$term%'");
    return response()->json($rows);
});

Route::get('/reels/ping', function (Request $request) {
    $host = $request->query('host');
    $out = shell_exec('ping -c 1 ' . $host);
    return response()->json(['output' => $out]);
});
