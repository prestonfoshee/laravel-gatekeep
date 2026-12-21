<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="csrf-token" content="{{ csrf_token() }}">
    <title>SSO admin</title>
    @foreach (($entry['styles'] ?? []) as $style)
        <link rel="stylesheet" href="{{ $style }}">
    @endforeach
</head>
<body>
    <div id="gatekeep-admin-root" data-config="{{ json_encode($config, JSON_THROW_ON_ERROR) }}"></div>
    @if (! empty($entry['script']))
        <script type="module" src="{{ $entry['script'] }}"></script>
    @endif
</body>
</html>
