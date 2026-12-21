<?php

use Illuminate\Support\Facades\DB;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

Route::get('/tickets/search', function (Request $request) {
    $query = $request->query('q');
    $rows = DB::select("SELECT id, subject FROM tickets WHERE subject LIKE '%$query%'");
    return response()->json($rows);
});
