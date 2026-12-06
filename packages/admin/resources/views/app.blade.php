<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>SSO admin</title>
    @foreach (($entry['styles'] ?? []) as $style)
        <link rel="stylesheet" href="{{ $style }}">
    @endforeach
    @if (! empty($entry['script']))
        <script type="module" src="{{ $entry['script'] }}"></script>
    @endif
</head>
<body>
    @inertia
</body>
</html>
