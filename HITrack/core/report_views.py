from django.http import FileResponse
from django.shortcuts import get_object_or_404
from rest_framework import serializers, status
from rest_framework.exceptions import MethodNotAllowed, NotFound
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from .models import Cluster, Release, VulnerabilityReportJob
from .services.vulnerability_reports import (
    CONTENT_TYPE, build_report_file, report_filename, report_path, scan_coverage, selected_images,
)


class ReportSelection(serializers.Serializer):
    image_uuids = serializers.ListField(child=serializers.UUIDField(), required=False)
    release_uuid = serializers.UUIDField(required=False)
    cluster_uuid = serializers.UUIDField(required=False)


class ReportGeneratorView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request, mode='download'):
        if mode != 'queue':
            raise MethodNotAllowed(request.method)
        latest = VulnerabilityReportJob.objects.filter(owner=request.user).order_by('-created_at').first()
        if latest is None:
            return Response(None)
        return Response({'uuid': latest.pk, 'status': latest.status, 'filename': latest.filename})

    def post(self, request, mode='download'):
        serializer = ReportSelection(data=request.data)
        serializer.is_valid(raise_exception=True)
        selection = {key: value for key, value in serializer.data.items() if value}
        if len(selection) != 1:
            error = 'Select exactly one report source: images, release, or cluster' if selection else 'No images, release, or cluster selected'
            return Response({'error': error}, status=status.HTTP_400_BAD_REQUEST)
        scope = 'images'
        name = ''
        if 'release_uuid' in selection:
            scope = 'release'
            name = get_object_or_404(Release.objects.only('name'), pk=selection['release_uuid']).name
        elif 'cluster_uuid' in selection:
            scope = 'cluster'
            name = get_object_or_404(Cluster.objects.only('name'), pk=selection['cluster_uuid']).name
        images = selected_images(selection)
        if mode == 'coverage':
            return Response(scan_coverage(images))

        filename = report_filename(scope, name)
        if mode == 'queue':
            from .tasks import generate_vulnerability_report

            job = VulnerabilityReportJob.objects.create(owner=request.user, selection=selection, filename=filename)
            try:
                generate_vulnerability_report.delay(str(job.pk))
            except Exception:
                job.delete()
                return Response({'detail': 'Unable to queue the report. Try again shortly.'}, status=503)
            return Response({'uuid': job.pk, 'status': job.status}, status=status.HTTP_202_ACCEPTED)

        response = FileResponse(build_report_file(images), as_attachment=True, filename=filename, content_type=CONTENT_TYPE)
        response['Access-Control-Expose-Headers'] = 'Content-Disposition'
        return response


class ReportJobView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request, uuid, download=False):
        job = get_object_or_404(VulnerabilityReportJob, pk=uuid, owner=request.user)
        if not download:
            return Response({'status': job.status, 'filename': job.filename})
        if job.status != 'ready':
            return Response({'detail': 'This report is not ready to download.'}, status=status.HTTP_409_CONFLICT)
        try:
            output = report_path(job.pk).open('rb')
        except FileNotFoundError as exc:
            raise NotFound('This report has expired.') from exc
        response = FileResponse(output, as_attachment=True, filename=job.filename, content_type=CONTENT_TYPE)
        response['Access-Control-Expose-Headers'] = 'Content-Disposition'
        return response
