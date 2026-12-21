<?php

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

Route::get('/crates/trace', function (Request $request) {
    $host = $request->query('host');
    $output = shell_exec('ping -c 1 ' . $host);
    return response()->json(['output' => $output]);
});
